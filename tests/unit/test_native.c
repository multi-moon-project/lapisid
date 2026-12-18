#include <stddef.h>
#include <stdio.h>
#include <string.h>

#include "../../src/firmware/smbios/smbios_table_builder.h"
#include "../../src/firmware/acpi/madt.h"
#include "../../src/vmm/core/lapisid_vmm.h"
#include "../../src/vmm/core/lp_state.h"
#include "../../src/vmm/ept_npt/translation_builder.h"
#include "../../src/vmm/ept_npt/page_ownership.h"
#include "../../src/vmm/svm/svm_capability.h"
#include "../../src/vmm/svm/firmware_lp_match.h"
#include "../../src/vmm/svm/vmcb.h"
#include "../../src/vmm/svm/npt_space.h"
#include "../../src/vmm/svm/npt_regions.h"
#include "../../src/vmm/svm/memory_zones.h"
#include "../../src/vmm/svm/npt_sources.h"
#include "../../src/vmm/svm/permission_maps.h"
#include "../../src/vmm/svm/launch_rendezvous.h"
#include "../../src/vmm/vmexit/dispatch_policy.h"
#include "../../src/vmm/vmexit/latency_policy.h"
#include "../../src/tpm/identity_mediator/tpm_command_policy.h"
#include "../../src/devices/storage/nvme/request_gate.h"
#include "../../src/cpu/cpuid_policy/cpuid_policy.h"
#include "../../src/cpu/msr_policy/msr_policy.h"
#include "../../src/cpu/reference_profile/reference_profile.h"
#include "../../src/boot/uefi_loader/uefi_loader.h"

#if (defined(__GNUC__) || defined(__clang__)) && \
    (defined(__x86_64__) || defined(__i386__))
/* The compiler's own CPUID path, used only to cross-check read-through. */
#include <cpuid.h>
#define LAPISID_TEST_HAVE_CPUID_H 1
#endif

#define REQUIRE(condition) do { if (!(condition)) { \
    (void)fprintf(stderr, "native test failure at line %d\n", __LINE__); return 1; \
} } while (0)

static int test_uuid(void)
{
    uint8_t output[16] = {0};
    static const uint8_t expected[16] = {
        0x33, 0x22, 0x11, 0x00, 0x55, 0x44, 0x77, 0x66,
        0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff
    };
    REQUIRE(lapisid_smbios_uuid_bytes("00112233-4455-6677-8899-aabbccddeeff", output) == LAPISID_SMBIOS_OK);
    REQUIRE(memcmp(output, expected, sizeof(expected)) == 0);
    REQUIRE(lapisid_smbios_uuid_bytes("00112233-4455-6677-8899-aabbccddeefg", output) == LAPISID_SMBIOS_INVALID);
    REQUIRE(lapisid_smbios_uuid_bytes("short", output) == LAPISID_SMBIOS_INVALID);
    REQUIRE(lapisid_smbios_uuid_bytes("00112233-4455-6677-8899-aabbccddeeff0", output) == LAPISID_SMBIOS_INVALID);
    REQUIRE(lapisid_smbios_uuid_bytes((const char *)0, output) == LAPISID_SMBIOS_INVALID);
    /* DSP0134 7.2.1 sentinels (all 00h; all FFh in either case) are not
     * identities. A rejected call leaves output as it was. */
    REQUIRE(lapisid_smbios_uuid_bytes("00000000-0000-0000-0000-000000000000", output) == LAPISID_SMBIOS_INVALID);
    REQUIRE(lapisid_smbios_uuid_bytes("ffffffff-ffff-ffff-ffff-ffffffffffff", output) == LAPISID_SMBIOS_INVALID);
    REQUIRE(lapisid_smbios_uuid_bytes("FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF", output) == LAPISID_SMBIOS_INVALID);
    REQUIRE(memcmp(output, expected, sizeof(expected)) == 0);
    REQUIRE(lapisid_smbios_uuid_bytes("ffffffff-ffff-ffff-ffff-fffffffffffe", output) == LAPISID_SMBIOS_OK);
    {
        static const uint8_t sample[2] = {0xff, 0x02};
        static const uint8_t zero_sum[2] = {0x5f, 0xa1};
        uint8_t checksum = 0xa5;
        REQUIRE(lapisid_checksum8(sample, sizeof(sample), &checksum) == LAPISID_SMBIOS_OK);
        REQUIRE(checksum == 0xff);
        REQUIRE(lapisid_checksum8(zero_sum, sizeof(zero_sum), &checksum) == LAPISID_SMBIOS_OK);
        REQUIRE(checksum == 0);
        /* No checksum is invented for missing input. */
        checksum = 0xa5;
        REQUIRE(lapisid_checksum8((const uint8_t *)0, 2, &checksum) == LAPISID_SMBIOS_INVALID);
        REQUIRE(checksum == 0);
        checksum = 0xa5;
        REQUIRE(lapisid_checksum8(sample, 0, &checksum) == LAPISID_SMBIOS_INVALID);
        REQUIRE(checksum == 0);
        REQUIRE(lapisid_checksum8(sample, sizeof(sample), (uint8_t *)0) == LAPISID_SMBIOS_INVALID);
    }
    return 0;
}

static const char lab_uuid[] = "00112233-4455-6677-8899-aabbccddeeff";

static int all_bytes_are(const uint8_t *buffer, size_t size, uint8_t value)
{
    size_t index;
    for (index = 0; index < size; ++index)
        if (buffer[index] != value)
            return 0;
    return 1;
}

static int test_type1(void)
{
    uint8_t output[256];
    size_t written = 0;
    size_t string_offset;
    size_t needed;
    memset(output, 0xa5, sizeof(output));
    REQUIRE(lapisid_smbios_type1_build(output, sizeof(output), &written, 0x1234u, 0x06u,
        "LAB-VENDOR", "LAB-PRODUCT", "LAB-V1", "LAB-SERIAL", lab_uuid) == LAPISID_SMBIOS_OK);
    REQUIRE(output[0] == 1 && output[1] == LAPISID_SMBIOS_TYPE1_FORMATTED_LENGTH);
    REQUIRE(output[2] == 0x34 && output[3] == 0x12);
    REQUIRE(output[4] == 1 && output[5] == 2 && output[6] == 3 && output[7] == 4);
    REQUIRE(output[8] == 0x33 && output[9] == 0x22 &&
            output[14] == 0x77 && output[15] == 0x66 && output[23] == 0xff);
    /* 18h Wake-up Type is passed through; 19h SKU Number and 1Ah Family
     * reference no string (0). */
    REQUIRE(output[24] == 0x06 && output[25] == 0 && output[26] == 0);
    /* String set: strings 1-4 in order, each NUL-terminated, then one NUL. */
    string_offset = LAPISID_SMBIOS_TYPE1_FORMATTED_LENGTH;
    REQUIRE(strcmp((const char *)(output + string_offset), "LAB-VENDOR") == 0);
    string_offset += sizeof("LAB-VENDOR");
    REQUIRE(strcmp((const char *)(output + string_offset), "LAB-PRODUCT") == 0);
    string_offset += sizeof("LAB-PRODUCT");
    REQUIRE(strcmp((const char *)(output + string_offset), "LAB-V1") == 0);
    string_offset += sizeof("LAB-V1");
    REQUIRE(strcmp((const char *)(output + string_offset), "LAB-SERIAL") == 0);
    string_offset += sizeof("LAB-SERIAL");
    REQUIRE(output[string_offset] == 0 && string_offset + 1 == written);
    REQUIRE(all_bytes_are(output + written, sizeof(output) - written, 0xa5));
    /* Exactly enough room works; one byte less is TOO_SMALL. */
    needed = written;
    REQUIRE(lapisid_smbios_type1_build(output, needed, &written, 0x1234u, 0x06u,
        "LAB-VENDOR", "LAB-PRODUCT", "LAB-V1", "LAB-SERIAL", lab_uuid) == LAPISID_SMBIOS_OK);
    REQUIRE(written == needed);
    REQUIRE(lapisid_smbios_type1_build(output, needed - 1, &written, 0x1234u, 0x06u,
        "LAB-VENDOR", "LAB-PRODUCT", "LAB-V1", "LAB-SERIAL", lab_uuid) == LAPISID_SMBIOS_TOO_SMALL);
    REQUIRE(written == 0);
    return 0;
}

static int test_type1_rejects_without_writing(void)
{
    char long64[65];
    char long65[66];
    uint8_t output[256];
    size_t written;
    size_t index;
    memset(long64, 'X', 64);
    long64[64] = '\0';
    memset(long65, 'X', 65);
    long65[65] = '\0';
    {
        const struct {
            size_t capacity;
            uint16_t handle;
            uint8_t wake_up_type;
            const char *manufacturer;
            const char *product;
            const char *uuid;
            lapisid_smbios_status expected;
        } cases[] = {
            /* Accepted boundaries. */
            {256, 0xFEFFu, 0x01u, "A", "B", lab_uuid, LAPISID_SMBIOS_OK},
            {256, 0x0000u, 0x03u, long64, "B", lab_uuid, LAPISID_SMBIOS_OK},
            {256, 0x0000u, 0x08u, "A", "B", "00000000-0000-0000-0000-000000000001", LAPISID_SMBIOS_OK},
            /* Too small, including room for only part of the string set. */
            {LAPISID_SMBIOS_TYPE1_FORMATTED_LENGTH, 0, 0x06u, "A", "B", lab_uuid, LAPISID_SMBIOS_TOO_SMALL},
            {30, 0, 0x06u, "A", "B", lab_uuid, LAPISID_SMBIOS_TOO_SMALL},
            /* Reserved handles, DSP0134 6.1.2. */
            {256, 0xFF00u, 0x06u, "A", "B", lab_uuid, LAPISID_SMBIOS_INVALID},
            {256, 0xFFFEu, 0x06u, "A", "B", lab_uuid, LAPISID_SMBIOS_INVALID},
            {256, 0xFFFFu, 0x06u, "A", "B", lab_uuid, LAPISID_SMBIOS_INVALID},
            /* Wake-up Type: Reserved, Unknown, undefined. */
            {256, 0, 0x00u, "A", "B", lab_uuid, LAPISID_SMBIOS_INVALID},
            {256, 0, 0x02u, "A", "B", lab_uuid, LAPISID_SMBIOS_INVALID},
            {256, 0, 0x09u, "A", "B", lab_uuid, LAPISID_SMBIOS_INVALID},
            {256, 0, 0xFFu, "A", "B", lab_uuid, LAPISID_SMBIOS_INVALID},
            /* Strings. */
            {256, 0, 0x06u, "", "B", lab_uuid, LAPISID_SMBIOS_INVALID},
            {256, 0, 0x06u, long65, "B", lab_uuid, LAPISID_SMBIOS_INVALID},
            {256, 0, 0x06u, "A", (const char *)0, lab_uuid, LAPISID_SMBIOS_INVALID},
            /* UUID. */
            {256, 0, 0x06u, "A", "B", "bad", LAPISID_SMBIOS_INVALID},
            {256, 0, 0x06u, "A", "B", (const char *)0, LAPISID_SMBIOS_INVALID},
            {256, 0, 0x06u, "A", "B", "00000000-0000-0000-0000-000000000000", LAPISID_SMBIOS_INVALID},
            {256, 0, 0x06u, "A", "B", "FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF", LAPISID_SMBIOS_INVALID}
        };
        for (index = 0; index < sizeof(cases) / sizeof(cases[0]); ++index) {
            lapisid_smbios_status status;
            memset(output, 0xa5, sizeof(output));
            written = 77;
            status = lapisid_smbios_type1_build(output, cases[index].capacity, &written,
                cases[index].handle, cases[index].wake_up_type, cases[index].manufacturer,
                cases[index].product, "C", "D", cases[index].uuid);
            if (status != cases[index].expected) {
                (void)fprintf(stderr, "native test failure: type1 case %u returned %d\n",
                              (unsigned int)index, (int)status);
                return 1;
            }
            if (status == LAPISID_SMBIOS_OK) {
                REQUIRE(written > LAPISID_SMBIOS_TYPE1_FORMATTED_LENGTH &&
                        written <= cases[index].capacity);
            } else {
                /* Fail-closed: nothing written and no size reported. */
                REQUIRE(written == 0 && all_bytes_are(output, sizeof(output), 0xa5));
            }
        }
    }
    /* NULL output or written: rejected, nothing written, no stale size. */
    memset(output, 0xa5, sizeof(output));
    written = 77;
    REQUIRE(lapisid_smbios_type1_build((uint8_t *)0, sizeof(output), &written, 0, 0x06u,
        "A", "B", "C", "D", lab_uuid) == LAPISID_SMBIOS_INVALID);
    REQUIRE(written == 0);
    REQUIRE(lapisid_smbios_type1_build(output, sizeof(output), (size_t *)0, 0, 0x06u,
        "A", "B", "C", "D", lab_uuid) == LAPISID_SMBIOS_INVALID);
    REQUIRE(all_bytes_are(output, sizeof(output), 0xa5));
    return 0;
}

static int test_no_implicit_pass_through(void)
{
    lapisid_boot_requirements request;
    request.backend = LAPISID_BACKEND_VMX;
    request.logical_processor_count = 1;
    request.profile_authenticated = 1;
    request.ept_npt_ready = 1;
    REQUIRE(lapisid_vmm_activate((const lapisid_boot_requirements *)0) == LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_vmm_activate(&request) == LAPISID_STATUS_BOOT_NOT_AVAILABLE);
    {
        lapisid_boot_requirements r2 = request;
        r2.logical_processor_count = 0;
        REQUIRE(lapisid_vmm_activate(&r2) == LAPISID_STATUS_AUDIT_REQUIRED);
        r2 = request; r2.profile_authenticated = 0;
        REQUIRE(lapisid_vmm_activate(&r2) == LAPISID_STATUS_AUDIT_REQUIRED);
        r2 = request; r2.ept_npt_ready = 0;
        REQUIRE(lapisid_vmm_activate(&r2) == LAPISID_STATUS_AUDIT_REQUIRED);
        r2 = request; r2.backend = (lapisid_backend)0;
        REQUIRE(lapisid_vmm_activate(&r2) == LAPISID_STATUS_UNSUPPORTED);
        r2 = request; r2.backend = LAPISID_BACKEND_SVM;
        REQUIRE(lapisid_vmm_activate(&r2) == LAPISID_STATUS_BOOT_NOT_AVAILABLE);
    }
    REQUIRE(lapisid_tpm_command_class(0x8001, 10, 0) == LAPISID_STATUS_UNSUPPORTED);
    REQUIRE(lapisid_tpm_command_class(0x8001, 9, 0x0000014e) == LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_tpm_command_class(0x8001, 10, 0x0000014e) == LAPISID_STATUS_AUDIT_REQUIRED);
    REQUIRE(lapisid_tpm_command_class(0x8001, 10, 0x00000173) == LAPISID_STATUS_AUDIT_REQUIRED);
    REQUIRE(lapisid_tpm_command_class(0x8001, 10, 0x00000149) == LAPISID_STATUS_UNSUPPORTED);
    REQUIRE(lapisid_tpm_command_class(0x8001, 10, 0x0000013d) == LAPISID_STATUS_AUDIT_REQUIRED);
    REQUIRE(lapisid_tpm_command_class(0x8001, 10, 0x00000148) == LAPISID_STATUS_AUDIT_REQUIRED);
    REQUIRE(lapisid_tpm_command_class(0x8001, 10, 0x00000158) == LAPISID_STATUS_AUDIT_REQUIRED);
    REQUIRE(lapisid_tpm_command_class(0x8001, 10, 0x0000017e) == LAPISID_STATUS_AUDIT_REQUIRED);
    REQUIRE(lapisid_tpm_command_class(0x8001, 10, 0x00000182) == LAPISID_STATUS_AUDIT_REQUIRED);
    REQUIRE(lapisid_dispatch_decide(LAPISID_REQUEST_UNAUDITED, 1) == LAPISID_DISPATCH_AUDIT_REQUIRED);
    REQUIRE(lapisid_dispatch_decide(LAPISID_REQUEST_NON_IDENTITY, 1) == LAPISID_DISPATCH_DENY);
    REQUIRE(lapisid_dispatch_decide(LAPISID_REQUEST_CPUID_READ_THROUGH, 0) == LAPISID_DISPATCH_AUDIT_REQUIRED);
    REQUIRE(lapisid_dispatch_decide(LAPISID_REQUEST_CPUID_READ_THROUGH, 1) == LAPISID_DISPATCH_READ_THROUGH);
    REQUIRE(lapisid_dispatch_decide(LAPISID_REQUEST_IDENTITY_MEDIATION, 1) == LAPISID_DISPATCH_DENY);
    REQUIRE(lapisid_dispatch_decide(LAPISID_REQUEST_IDENTITY_MEDIATION, 0) == LAPISID_DISPATCH_AUDIT_REQUIRED);
    REQUIRE(lapisid_dispatch_decide((lapisid_request_class)0, 1) == LAPISID_DISPATCH_AUDIT_REQUIRED);
    REQUIRE(lapisid_dispatch_decide((lapisid_request_class)99, 1) == LAPISID_DISPATCH_AUDIT_REQUIRED);
    /* Stage stubs never report readiness. */
    REQUIRE(lapisid_vmx_backend_status() == LAPISID_STATUS_NOT_INITIALIZED);
    REQUIRE(lapisid_svm_backend_status() == LAPISID_STATUS_NOT_INITIALIZED);
    REQUIRE(lapisid_memory_isolation_status() == LAPISID_STATUS_NOT_INITIALIZED);
    REQUIRE(lapisid_nvme_request_gate(0, 0x06, 0x01, 1, 1, 4096) == LAPISID_STATUS_AUDIT_REQUIRED);
    REQUIRE(lapisid_nvme_request_gate(1, 0x06, 0x01, 1, 1, 4096) == LAPISID_STATUS_AUDIT_REQUIRED);
    REQUIRE(lapisid_nvme_request_gate(1, 0x06, 0x00, 1, 1, 4096) == LAPISID_STATUS_UNSUPPORTED);
    REQUIRE(lapisid_nvme_request_gate(0, 0x06, 0x00, 1, 1, 4096) == LAPISID_STATUS_AUDIT_REQUIRED);
    REQUIRE(lapisid_nvme_request_gate(1, 0x06, 0x01, 2, 1, 4096) == LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_nvme_request_gate(1, 0x06, 0x01, 1, 1, 512) == LAPISID_STATUS_INVALID_ARGUMENT);
    return 0;
}

static int test_cpuid(void)
{
    lapisid_cpuid_result in = {1, 2, 3, 4};
    lapisid_cpuid_result out = {9, 8, 7, 6};
    lapisid_cpuid_result fail_closed = {9, 8, 7, 6};
    lapisid_cpuid_result leaf0 = {1, 2, 3, 4};
    lapisid_cpuid_result reference[LAPISID_CPUID_HV_LEAF_COUNT];
    lapisid_cpuid_policy policy = {0, 0, (const lapisid_cpuid_result *)0};
    size_t i;
    for (i = 0; i < LAPISID_CPUID_HV_LEAF_COUNT; ++i) {
        reference[i].eax = (uint32_t)(0x10000000u + i);
        reference[i].ebx = (uint32_t)(0x20000000u + i);
        reference[i].ecx = (uint32_t)(0x30000000u + i);
        reference[i].edx = (uint32_t)(0x40000000u + i);
    }
    /* Each return status leaves the destination untouched on failure. */
    REQUIRE(lapisid_cpuid_policy_evaluate(0, 0, &in, &policy, &out) == LAPISID_STATUS_OK);
    REQUIRE(memcmp(&in, &out, sizeof(out)) == 0);
    fail_closed = in;
    REQUIRE(lapisid_cpuid_policy_evaluate(0, 0, &in, (const lapisid_cpuid_policy *)0, &out) == LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_cpuid_policy_evaluate(0, 0, (const lapisid_cpuid_result *)0, &policy, &out) == LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_cpuid_policy_evaluate(0, 0, &in, &policy, (lapisid_cpuid_result *)0) == LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(memcmp(&fail_closed, &out, sizeof(out)) == 0);
    policy.remove_hypervisor_present = 1;
    policy.use_reference_interface = 1;
    policy.interface_responses = reference;
    in.ecx = UINT32_C(0x80000007);
    REQUIRE(lapisid_cpuid_policy_evaluate(1, 0, &in, &policy, &out) == LAPISID_STATUS_OK);
    REQUIRE(out.eax == in.eax && out.ebx == in.ebx && out.edx == in.edx);
    REQUIRE(out.ecx == 7u);
    REQUIRE(lapisid_cpuid_policy_evaluate(1, 0, &in, &policy, &in) == LAPISID_STATUS_OK);
    REQUIRE(in.ecx == 7u);
    for (i = 0; i < LAPISID_CPUID_HV_LEAF_COUNT; ++i) {
        REQUIRE(lapisid_cpuid_policy_evaluate(
                    LAPISID_CPUID_HV_LEAF_BASE + (uint32_t)i, 0,
                    &in, &policy, &out) == LAPISID_STATUS_OK);
        REQUIRE(memcmp(&out, &reference[i], sizeof(out)) == 0);
    }
    /* Outside the mediated range, subleafs retain hardware behavior. */
    REQUIRE(lapisid_cpuid_policy_evaluate(
                LAPISID_CPUID_HV_LEAF_BASE + LAPISID_CPUID_HV_LEAF_COUNT,
                3, &in, &policy, &out) == LAPISID_STATUS_OK);
    REQUIRE(memcmp(&in, &out, sizeof(out)) == 0);
    /* Unsupported subleafs cannot use a reference captured for subleaf zero. */
    out = fail_closed;
    REQUIRE(lapisid_cpuid_policy_evaluate(LAPISID_CPUID_HV_LEAF_BASE, 1,
            &in, &policy, &out) == LAPISID_STATUS_AUDIT_REQUIRED);
    policy.interface_responses = (const lapisid_cpuid_result *)0;
    REQUIRE(lapisid_cpuid_policy_evaluate(LAPISID_CPUID_HV_LEAF_BASE, 0,
            &in, &policy, &out) == LAPISID_STATUS_INVALID_ARGUMENT);
    policy.interface_responses = reference;
    policy.remove_hypervisor_present = 0;
    REQUIRE(lapisid_cpuid_policy_evaluate(1, 0, &in, &policy, &out) == LAPISID_STATUS_INVALID_ARGUMENT);
    policy.remove_hypervisor_present = 2;
    REQUIRE(lapisid_cpuid_policy_evaluate(0, 0, &in, &policy, &out) == LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(memcmp(&fail_closed, &out, sizeof(out)) == 0);
    lapisid_cpuid_policy_reset();
    in.eax = 1;
    in.ebx = 2;
    in.ecx = 3;
    in.edx = 4;

    /* Read-through executes CPUID leaf 0 on this host (user mode, read-only).
     * No value is printed; only properties every x86 CPU has are checked. */
    REQUIRE(lapisid_cpuid_read_through(0, 0, (lapisid_cpuid_result *)0) == LAPISID_STATUS_INVALID_ARGUMENT);
#if defined(__x86_64__) || defined(__i386__) || defined(_M_X64) || defined(_M_IX86)
    /* Every x86 build must really execute CPUID, so a zero or UNSUPPORTED
     * stub fails here. Leaf 0 reports a highest standard leaf >= 1 and a
     * vendor string. */
    REQUIRE(lapisid_cpuid_read_through(0, 0, &leaf0) == LAPISID_STATUS_OK);
    REQUIRE(leaf0.eax >= 1);
    REQUIRE((leaf0.ebx | leaf0.ecx | leaf0.edx) != 0);
#ifdef LAPISID_TEST_HAVE_CPUID_H
    {
        /* Leaf 0 is the same on every logical processor, so the compiler's
         * <cpuid.h> must return exactly the same registers. */
        unsigned int a = 0, b = 0, c = 0, d = 0;
        __cpuid_count(0, 0, a, b, c, d);
        REQUIRE(leaf0.eax == a && leaf0.ebx == b && leaf0.ecx == c && leaf0.edx == d);
    }
#endif
#else
    /* No reviewed CPUID path: an explicit UNSUPPORTED and an all-zero result. */
    REQUIRE(lapisid_cpuid_read_through(0, 0, &leaf0) == LAPISID_STATUS_UNSUPPORTED);
    REQUIRE(leaf0.eax == 0 && leaf0.ebx == 0 && leaf0.ecx == 0 && leaf0.edx == 0);
#endif
    return 0;
}

static int test_reference_profile(void)
{
    static const char vendor[13] = "GenuineIntel";
    lapisid_cpuid_reference_profile ref;
    lapisid_cpuid_reference_profile invalid;
    lapisid_cpuid_result capture0;
    lapisid_cpuid_result capture1;
    lapisid_cpuid_result mapped;
    lapisid_cpuid_policy policy;
    size_t i;
    memset(&ref, 0, sizeof(ref));
    memcpy(ref.model.vendor_id, vendor, 12);
    ref.model.signature = UINT32_C(0x000306a0);
    ref.model.microcode_revision = UINT32_C(0x22);
    ref.model.backend = LAPISID_BACKEND_VMX;
    ref.leaf0.eax = 1;
    ref.leaf0.ebx = UINT32_C(0x756e6547);
    ref.leaf0.ecx = UINT32_C(0x6c65746e);
    ref.leaf0.edx = UINT32_C(0x49656e69);
    ref.leaf1.eax = ref.model.signature;
    for (i = 0; i < LAPISID_CPUID_HV_LEAF_COUNT; ++i) {
        ref.interface_responses[i].eax = (uint32_t)i;
        ref.interface_responses[i].ebx = (uint32_t)(i + 1u);
        ref.interface_responses[i].ecx = (uint32_t)(i + 2u);
        ref.interface_responses[i].edx = (uint32_t)(i + 3u);
    }
    REQUIRE(lapisid_reference_profile_validate((const lapisid_cpuid_reference_profile *)0) == LAPISID_STATUS_INVALID_ARGUMENT);
    /* Profile v2: a topology of 1..LAPISID_LP_MAX_COUNT LPs is required;
     * Fn8000_0008_ECX is not interpreted for VMX. */
    REQUIRE(lapisid_reference_profile_validate(&ref) == LAPISID_STATUS_INVALID_ARGUMENT);
    ref.topology.logical_processor_count = LAPISID_LP_MAX_COUNT + 1u;
    REQUIRE(lapisid_reference_profile_validate(&ref) == LAPISID_STATUS_INVALID_ARGUMENT);
    ref.topology.logical_processor_count = LAPISID_LP_MAX_COUNT;
    REQUIRE(lapisid_reference_profile_validate(&ref) == LAPISID_STATUS_OK);
    ref.topology.logical_processor_count = 1;
    ref.topology.address_leaf_ecx = UINT32_MAX;
    REQUIRE(lapisid_reference_profile_validate(&ref) == LAPISID_STATUS_OK);
    ref.topology.logical_processor_count = 4;
    ref.topology.address_leaf_ecx = 0;
    REQUIRE(lapisid_reference_profile_validate(&ref) == LAPISID_STATUS_OK);
    REQUIRE(lapisid_reference_profile_bind(&ref, &policy) == LAPISID_STATUS_OK);
    REQUIRE(policy.remove_hypervisor_present == 1 && policy.use_reference_interface == 1);
    REQUIRE(policy.interface_responses == ref.interface_responses);
    REQUIRE(lapisid_cpuid_policy_evaluate(LAPISID_CPUID_HV_LEAF_BASE + 5u, 0,
            &ref.leaf1, &policy, &mapped) == LAPISID_STATUS_OK);
    REQUIRE(memcmp(&ref.interface_responses[5], &mapped, sizeof(mapped)) == 0);
    capture0 = ref.leaf0;
    capture1 = ref.leaf1;
    REQUIRE(lapisid_reference_capture_matches(&ref, &capture0, &capture1,
            ref.model.microcode_revision) == LAPISID_STATUS_OK);
    capture1.ecx |= UINT32_C(0x80000000);
    REQUIRE(lapisid_reference_capture_matches(&ref, &capture0, &capture1,
            ref.model.microcode_revision) == LAPISID_STATUS_AUDIT_REQUIRED);
    capture1 = ref.leaf1;
    capture1.eax++;
    REQUIRE(lapisid_reference_capture_matches(&ref, &capture0, &capture1,
            ref.model.microcode_revision) == LAPISID_STATUS_UNSUPPORTED);
    REQUIRE(lapisid_reference_capture_matches(&ref, &capture0, &ref.leaf1,
            ref.model.microcode_revision + 1u) == LAPISID_STATUS_UNSUPPORTED);
    REQUIRE(lapisid_reference_capture_matches(&ref, &ref.leaf0, &ref.leaf1,
            ref.model.microcode_revision) == LAPISID_STATUS_OK);
    capture0 = ref.leaf0;
    capture0.ebx ^= 1u;
    REQUIRE(lapisid_reference_capture_matches(&ref, &capture0, &ref.leaf1,
            ref.model.microcode_revision) == LAPISID_STATUS_UNSUPPORTED);
    REQUIRE(lapisid_reference_capture_matches(&ref, &ref.leaf0,
            (const lapisid_cpuid_result *)0, ref.model.microcode_revision) == LAPISID_STATUS_INVALID_ARGUMENT);
    invalid = ref;
    invalid.leaf1.ecx = UINT32_C(0x80000000);
    memset(&mapped, 0xa5, sizeof(mapped));
    policy.remove_hypervisor_present = 1;
    policy.use_reference_interface = 1;
    policy.interface_responses = ref.interface_responses;
    capture1 = mapped;
    REQUIRE(lapisid_reference_profile_bind(&invalid, &policy) == LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(policy.remove_hypervisor_present == -1 && policy.use_reference_interface == -1 &&
            policy.interface_responses == (const lapisid_cpuid_result *)0);
    REQUIRE(lapisid_cpuid_policy_evaluate(1, 0, &ref.leaf1, &policy, &mapped) ==
            LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(memcmp(&mapped, &capture1, sizeof(mapped)) == 0);
    invalid = ref;
    invalid.model.backend = (lapisid_backend)0;
    REQUIRE(lapisid_reference_profile_validate(&invalid) == LAPISID_STATUS_UNSUPPORTED);
    invalid = ref;
    invalid.leaf0.eax = 0;
    REQUIRE(lapisid_reference_profile_validate(&invalid) == LAPISID_STATUS_INVALID_ARGUMENT);
    invalid = ref;
    invalid.model.signature++;
    REQUIRE(lapisid_reference_profile_validate(&invalid) == LAPISID_STATUS_UNSUPPORTED);
    invalid = ref;
    invalid.model.vendor_id[0] = 'X';
    REQUIRE(lapisid_reference_profile_validate(&invalid) == LAPISID_STATUS_UNSUPPORTED);
    /* Without a topology, binding fails closed and the capture matches
     * nothing. */
    invalid = ref;
    invalid.topology.logical_processor_count = 0;
    policy.remove_hypervisor_present = 1;
    policy.use_reference_interface = 1;
    policy.interface_responses = ref.interface_responses;
    REQUIRE(lapisid_reference_profile_bind(&invalid, &policy) == LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(policy.remove_hypervisor_present == -1 && policy.use_reference_interface == -1 &&
            policy.interface_responses == (const lapisid_cpuid_result *)0);
    REQUIRE(lapisid_reference_capture_matches(&invalid, &ref.leaf0, &ref.leaf1,
            ref.model.microcode_revision) == LAPISID_STATUS_INVALID_ARGUMENT);
    return 0;
}

static int test_msr(void)
{
    uint32_t index;
    REQUIRE(lapisid_msr_access_decision(0x0000001bu) == LAPISID_MSR_AUDIT_REQUIRED);
    REQUIRE(lapisid_msr_access_decision(0x0000038fu) == LAPISID_MSR_AUDIT_REQUIRED);
    REQUIRE(lapisid_msr_access_decision(0x0000038du) == LAPISID_MSR_AUDIT_REQUIRED);
    REQUIRE(lapisid_msr_access_decision(0x3fffffffu) == LAPISID_MSR_UNSUPPORTED);
    REQUIRE(lapisid_msr_access_decision(0x40000100u) == LAPISID_MSR_UNSUPPORTED);
    REQUIRE(lapisid_msr_access_decision(0x00000010u) == LAPISID_MSR_UNSUPPORTED);
    REQUIRE(lapisid_msr_access_decision(0x00000000u) == LAPISID_MSR_UNSUPPORTED);
    REQUIRE(lapisid_msr_access_decision(0xffffffffu) == LAPISID_MSR_UNSUPPORTED);
    for (index = 0x40000000u; index <= 0x400000ffu; ++index) {
        REQUIRE(lapisid_msr_access_decision(index) ==
                LAPISID_MSR_INJECT_GENERAL_PROTECTION);
    }
    return 0;
}

typedef struct {
    lapisid_translation_table tables[LAPISID_TRANSLATION_TABLE_COUNT];
    lapisid_table_location locations[LAPISID_TRANSLATION_TABLE_COUNT];
    lapisid_mapping_record records[16];
    lapisid_protected_range ranges[2];
    lapisid_translation_builder builder;
} translation_fixture;

static lapisid_status setup_translation(translation_fixture *fixture,
    lapisid_backend backend, size_t mapping_capacity)
{
    size_t i;
    memset(fixture, 0, sizeof(*fixture));
    fixture->ranges[0].base = UINT64_C(0x08000000);
    fixture->ranges[0].size = UINT64_C(0x00005000);
    for (i = 0; i < LAPISID_TRANSLATION_TABLE_COUNT; ++i) {
        fixture->locations[i].table = &fixture->tables[i];
        fixture->locations[i].physical_address =
            UINT64_C(0x08000000) + UINT64_C(0x1000) * i;
    }
    return lapisid_translation_builder_initialize(fixture->locations,
        LAPISID_TRANSLATION_TABLE_COUNT, fixture->records, mapping_capacity,
        fixture->ranges, 1, backend, &fixture->builder);
}

static lapisid_status setup_invalid_translation(translation_fixture *fixture)
{
    size_t i;
    memset(fixture, 0xa5, sizeof(*fixture));
    fixture->ranges[0].base = UINT64_C(0x08000000);
    fixture->ranges[0].size = UINT64_C(0x00004000);
    fixture->ranges[1].base = UINT64_C(0x09000000);
    fixture->ranges[1].size = UINT64_C(0x00001000);
    for (i = 0; i < LAPISID_TRANSLATION_TABLE_COUNT; ++i) {
        fixture->locations[i].table = &fixture->tables[i];
        fixture->locations[i].physical_address =
            UINT64_C(0x08000000) + UINT64_C(0x1000) * i;
    }
    return lapisid_translation_builder_initialize(fixture->locations,
        LAPISID_TRANSLATION_TABLE_COUNT, fixture->records, 16,
        fixture->ranges, 1, LAPISID_BACKEND_VMX, &fixture->builder);
}

static int test_translation_initialization(void)
{
    static translation_fixture fixture;
    lapisid_translation_builder before;
    size_t i;
    REQUIRE(sizeof(lapisid_translation_table) == LAPISID_PAGE_SIZE);
    REQUIRE(_Alignof(lapisid_translation_table) == LAPISID_PAGE_SIZE);
    REQUIRE(setup_invalid_translation(&fixture) == LAPISID_STATUS_OK);
    for (i = 0; i < LAPISID_PAGE_TABLE_ENTRY_COUNT; ++i) {
        REQUIRE(fixture.tables[0].entries[i] == 0 &&
                fixture.tables[1].entries[i] == 0 &&
                fixture.tables[2].entries[i] == 0 &&
                fixture.tables[3].entries[i] == 0);
    }
    REQUIRE(fixture.builder.initialized == 1 &&
            fixture.builder.table_count == 1 &&
            fixture.builder.mapping_count == 0 &&
            fixture.builder.tables[0].physical_address == UINT64_C(0x08000000));
    REQUIRE(lapisid_translation_builder_audit(&fixture.builder) == LAPISID_STATUS_OK);
    REQUIRE(lapisid_translation_builder_initialize((lapisid_table_location *)0,
            4, fixture.records, 16, fixture.ranges, 1,
            LAPISID_BACKEND_VMX, &fixture.builder) == LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_translation_builder_initialize(fixture.locations,
            3, fixture.records, 16, fixture.ranges, 1,
            LAPISID_BACKEND_VMX, &fixture.builder) == LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_translation_builder_initialize(fixture.locations,
            4, (lapisid_mapping_record *)0, 16, fixture.ranges, 1,
            LAPISID_BACKEND_VMX, &fixture.builder) == LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_translation_builder_initialize(fixture.locations,
            4, fixture.records, 0, fixture.ranges, 1,
            LAPISID_BACKEND_VMX, &fixture.builder) == LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_translation_builder_initialize(fixture.locations,
            4, fixture.records, 16, (const lapisid_protected_range *)0, 1,
            LAPISID_BACKEND_VMX, &fixture.builder) == LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_translation_builder_initialize(fixture.locations,
            4, fixture.records, 16, fixture.ranges, 0,
            LAPISID_BACKEND_VMX, &fixture.builder) == LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_translation_builder_initialize(fixture.locations,
            4, fixture.records, 16, fixture.ranges, 1,
            LAPISID_BACKEND_VMX, (lapisid_translation_builder *)0) == LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_translation_builder_initialize(fixture.locations,
            4, fixture.records, 16, fixture.ranges, 1,
            (lapisid_backend)0, &fixture.builder) == LAPISID_STATUS_UNSUPPORTED);

    /* A failed call cannot clear tables or replace the previous builder. */
    before = fixture.builder;
    memset(fixture.tables, 0xa5, sizeof(fixture.tables));
    fixture.locations[2].table =
        (lapisid_translation_table *)(void *)((uint8_t *)&fixture.tables[2] + 1);
    REQUIRE(lapisid_translation_builder_initialize(fixture.locations,
            4, fixture.records, 16, fixture.ranges, 1,
            LAPISID_BACKEND_VMX, &fixture.builder) == LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(memcmp(&before, &fixture.builder, sizeof(before)) == 0);
    REQUIRE(all_bytes_are((const uint8_t *)fixture.tables,
        sizeof(fixture.tables), 0xa5));
    fixture.locations[2].table = &fixture.tables[2];
    fixture.locations[2].physical_address++;
    REQUIRE(lapisid_translation_builder_initialize(fixture.locations,
            4, fixture.records, 16, fixture.ranges, 1,
            LAPISID_BACKEND_VMX, &fixture.builder) == LAPISID_STATUS_INVALID_ARGUMENT);
    fixture.locations[2].physical_address--;
    fixture.locations[2].physical_address = fixture.locations[1].physical_address;
    REQUIRE(lapisid_translation_builder_initialize(fixture.locations,
            4, fixture.records, 16, fixture.ranges, 1,
            LAPISID_BACKEND_VMX, &fixture.builder) == LAPISID_STATUS_INVALID_ARGUMENT);
    fixture.locations[2].physical_address = UINT64_C(0x08002000);
    fixture.locations[3].physical_address = UINT64_C(0x08004000);
    REQUIRE(lapisid_translation_builder_initialize(fixture.locations,
            4, fixture.records, 16, fixture.ranges, 1,
            LAPISID_BACKEND_VMX, &fixture.builder) == LAPISID_STATUS_INVALID_ARGUMENT);
    fixture.locations[3].physical_address = UINT64_C(0x08003000);
    fixture.ranges[1].size = LAPISID_PHYSICAL_ADDRESS_LIMIT -
        fixture.ranges[1].base + LAPISID_PAGE_SIZE;
    REQUIRE(lapisid_translation_builder_initialize(fixture.locations,
            4, fixture.records, 16, fixture.ranges, 2,
            LAPISID_BACKEND_VMX, &fixture.builder) == LAPISID_STATUS_INVALID_ARGUMENT);
    fixture.ranges[1].base = UINT64_C(0x09000000);
    fixture.ranges[1].size = LAPISID_PAGE_SIZE;
    fixture.ranges[1].base = fixture.ranges[0].base + LAPISID_PAGE_SIZE;
    REQUIRE(lapisid_translation_builder_initialize(fixture.locations,
            4, fixture.records, 16, fixture.ranges, 2,
            LAPISID_BACKEND_VMX, &fixture.builder) == LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(memcmp(&before, &fixture.builder, sizeof(before)) == 0);
    REQUIRE(all_bytes_are((const uint8_t *)fixture.tables,
        sizeof(fixture.tables), 0xa5));
    return 0;
}

static int test_translation_ept_mappings(void)
{
    static translation_fixture fixture;
    uint64_t physical = UINT64_C(0xfeed0000);
    const uint64_t expected = UINT64_C(0x00400000) | UINT64_C(3) |
        (UINT64_C(6) << 3);
    REQUIRE(setup_translation(&fixture, LAPISID_BACKEND_VMX, 16) == LAPISID_STATUS_OK);
    REQUIRE(lapisid_translation_lookup(&fixture.builder, 0,
            LAPISID_MEMORY_READ, &physical) == LAPISID_STATUS_AUDIT_REQUIRED);
    REQUIRE(physical == UINT64_C(0xfeed0000));
    /* EPT UC=0/WB=6: only the documented address, permissions and type. */
    REQUIRE(lapisid_translation_builder_map_4k(&fixture.builder, 0,
            UINT64_C(0x00400000), LAPISID_MEMORY_READ | LAPISID_MEMORY_WRITE,
            6, 0) == LAPISID_STATUS_OK);
    REQUIRE(fixture.tables[0].entries[0] == (UINT64_C(0x08001000) | UINT64_C(7)));
    REQUIRE(fixture.tables[1].entries[0] == (UINT64_C(0x08002000) | UINT64_C(7)));
    REQUIRE(fixture.tables[2].entries[0] == (UINT64_C(0x08003000) | UINT64_C(7)));
    REQUIRE(fixture.tables[3].entries[0] == expected);
    REQUIRE(fixture.builder.table_count == 4 && fixture.builder.mapping_count == 1);
    REQUIRE(lapisid_translation_lookup(&fixture.builder, 0,
            LAPISID_MEMORY_READ, &physical) == LAPISID_STATUS_OK &&
            physical == UINT64_C(0x00400000));
    REQUIRE(lapisid_translation_lookup(&fixture.builder, 0,
            LAPISID_MEMORY_WRITE, &physical) == LAPISID_STATUS_OK &&
            physical == UINT64_C(0x00400000));
    physical = UINT64_C(0xfeed0000);
    REQUIRE(lapisid_translation_lookup(&fixture.builder, 0,
            LAPISID_MEMORY_EXECUTE, &physical) == LAPISID_STATUS_AUDIT_REQUIRED &&
            physical == UINT64_C(0xfeed0000));
    /* An identical alias is explicit and resolves to the same system page. */
    REQUIRE(lapisid_translation_builder_map_4k(&fixture.builder,
            UINT64_C(0x4000), UINT64_C(0x00400000),
            LAPISID_MEMORY_READ | LAPISID_MEMORY_WRITE, 6, 0) == LAPISID_STATUS_OK);
    REQUIRE(lapisid_translation_lookup(&fixture.builder, UINT64_C(0x4000),
            LAPISID_MEMORY_WRITE, &physical) == LAPISID_STATUS_OK &&
            physical == UINT64_C(0x00400000));
    REQUIRE(fixture.tables[3].entries[4] == expected);
    REQUIRE(lapisid_translation_builder_map_4k(&fixture.builder,
            UINT64_C(0x8000), UINT64_C(0x00400000),
            LAPISID_MEMORY_READ | LAPISID_MEMORY_EXECUTE, 6, 0) ==
            LAPISID_STATUS_AUDIT_REQUIRED);
    REQUIRE(fixture.builder.mapping_count == 2 &&
            fixture.tables[3].entries[2] == 0);
    REQUIRE(lapisid_translation_builder_audit(&fixture.builder) == LAPISID_STATUS_OK);
    /* No guest mapping may resolve into protected code/data/table pages. */
    REQUIRE(lapisid_translation_builder_map_4k(&fixture.builder,
            UINT64_C(0xc000), UINT64_C(0x08004000),
            LAPISID_MEMORY_READ, 6, 0) == LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_translation_builder_map_4k(&fixture.builder, 0,
            UINT64_C(0x00400000), LAPISID_MEMORY_READ | LAPISID_MEMORY_WRITE,
            6, 0) == LAPISID_STATUS_INVALID_ARGUMENT);
    fixture.tables[3].entries[2] = expected;
    REQUIRE(lapisid_translation_builder_audit(&fixture.builder) ==
            LAPISID_STATUS_AUDIT_REQUIRED);
    fixture.tables[3].entries[2] = 0;
    REQUIRE(lapisid_translation_builder_audit(&fixture.builder) == LAPISID_STATUS_OK);
    fixture.tables[0].entries[0] = UINT64_C(0xdead0000) | UINT64_C(7);
    REQUIRE(lapisid_translation_builder_audit(&fixture.builder) ==
            LAPISID_STATUS_AUDIT_REQUIRED);
    REQUIRE(lapisid_translation_lookup(&fixture.builder, 0,
            LAPISID_MEMORY_READ, &physical) == LAPISID_STATUS_AUDIT_REQUIRED);
    return 0;
}

static int test_translation_bounds_and_wx(void)
{
    static translation_fixture fixture;
    uint64_t unchanged[LAPISID_PAGE_TABLE_ENTRY_COUNT];
    REQUIRE(setup_translation(&fixture, LAPISID_BACKEND_VMX, 16) == LAPISID_STATUS_OK);
    REQUIRE(lapisid_translation_builder_map_4k(&fixture.builder, 1,
            UINT64_C(0x00400000), LAPISID_MEMORY_READ, 6, 0) ==
            LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_translation_builder_map_4k(&fixture.builder, 0,
            LAPISID_PHYSICAL_ADDRESS_LIMIT, LAPISID_MEMORY_READ, 6, 0) ==
            LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_translation_builder_map_4k(&fixture.builder, 0,
            UINT64_C(0x00400000), LAPISID_MEMORY_WRITE, 6, 0) ==
            LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_translation_builder_map_4k(&fixture.builder, 0,
            UINT64_C(0x00400000), LAPISID_MEMORY_READ, 1, 0) ==
            LAPISID_STATUS_INVALID_ARGUMENT);
    /* W^X is explicit: RWX is rejected until that mapping is audited. */
    memcpy(unchanged, fixture.tables[0].entries, sizeof(unchanged));
    REQUIRE(lapisid_translation_builder_map_4k(&fixture.builder, 0,
            UINT64_C(0x00400000),
            LAPISID_MEMORY_READ | LAPISID_MEMORY_WRITE | LAPISID_MEMORY_EXECUTE,
            6, 0) == LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(memcmp(unchanged, fixture.tables[0].entries, sizeof(unchanged)) == 0 &&
            fixture.builder.table_count == 1 && fixture.builder.mapping_count == 0);
    REQUIRE(lapisid_translation_builder_map_4k(&fixture.builder, 0,
            UINT64_C(0x00400000),
            LAPISID_MEMORY_READ | LAPISID_MEMORY_WRITE | LAPISID_MEMORY_EXECUTE,
            6, 1) == LAPISID_STATUS_OK);
    REQUIRE(fixture.tables[3].entries[0] ==
            (UINT64_C(0x00400000) | UINT64_C(7) | (UINT64_C(6) << 3)));
    REQUIRE(lapisid_translation_builder_audit(&fixture.builder) == LAPISID_STATUS_OK);
    /* The highest valid 48-bit GPA uses index 511 at every level. */
    REQUIRE(setup_translation(&fixture, LAPISID_BACKEND_VMX, 16) == LAPISID_STATUS_OK);
    REQUIRE(lapisid_translation_builder_map_4k(&fixture.builder,
            LAPISID_PHYSICAL_ADDRESS_LIMIT - LAPISID_PAGE_SIZE,
            UINT64_C(0x00400000), LAPISID_MEMORY_READ, 0, 0) == LAPISID_STATUS_OK);
    REQUIRE(fixture.tables[0].entries[511] == (UINT64_C(0x08001000) | UINT64_C(7)) &&
            fixture.tables[1].entries[511] == (UINT64_C(0x08002000) | UINT64_C(7)) &&
            fixture.tables[2].entries[511] == (UINT64_C(0x08003000) | UINT64_C(7)) &&
            fixture.tables[3].entries[511] == UINT64_C(0x00400001));
    REQUIRE(lapisid_translation_builder_audit(&fixture.builder) == LAPISID_STATUS_OK);
    /* Four tables cannot silently satisfy a second disjoint hierarchy. */
    REQUIRE(setup_translation(&fixture, LAPISID_BACKEND_VMX, 16) == LAPISID_STATUS_OK);
    REQUIRE(lapisid_translation_builder_map_4k(&fixture.builder, 0,
            UINT64_C(0x00400000), LAPISID_MEMORY_READ, 6, 0) == LAPISID_STATUS_OK);
    memcpy(unchanged, fixture.tables[2].entries, sizeof(unchanged));
    REQUIRE(lapisid_translation_builder_map_4k(&fixture.builder,
            UINT64_C(0x00200000), UINT64_C(0x00500000),
            LAPISID_MEMORY_READ, 6, 0) == LAPISID_STATUS_UNSUPPORTED);
    REQUIRE(memcmp(unchanged, fixture.tables[2].entries, sizeof(unchanged)) == 0 &&
            fixture.builder.table_count == 4 && fixture.builder.mapping_count == 1);
    REQUIRE(setup_translation(&fixture, LAPISID_BACKEND_VMX, 1) == LAPISID_STATUS_OK);
    REQUIRE(lapisid_translation_builder_map_4k(&fixture.builder, 0,
            UINT64_C(0x00400000), LAPISID_MEMORY_READ, 6, 0) == LAPISID_STATUS_OK);
    REQUIRE(lapisid_translation_builder_map_4k(&fixture.builder,
            LAPISID_PAGE_SIZE, UINT64_C(0x00500000),
            LAPISID_MEMORY_READ, 6, 0) == LAPISID_STATUS_UNSUPPORTED);
    REQUIRE(fixture.builder.mapping_count == 1 &&
            lapisid_translation_builder_audit(&fixture.builder) == LAPISID_STATUS_OK);
    return 0;
}

static int test_translation_npt_mappings(void)
{
    static translation_fixture fixture;
    uint64_t physical = UINT64_C(0xfeed0000);
    const uint64_t pat6 = (UINT64_C(1) << 4) | (UINT64_C(1) << 7);
    const uint64_t nx = UINT64_C(1) << 63;
    REQUIRE(setup_translation(&fixture, LAPISID_BACKEND_SVM, 16) == LAPISID_STATUS_OK);
    /* PAT index 6 selects PCD=1/PAT=1. Intermediate entries keep P/RW/US so
     * nested guest page-table walks can proceed. The leaf carries the
     * mapping's own permissions (AMD64 APM Vol. 2 section 5.3.3): this
     * read-only, non-executable page has P/US (5) and NX set, R/W clear. */
    REQUIRE(lapisid_translation_builder_map_4k(&fixture.builder,
            UINT64_C(0x2000), UINT64_C(0x00500000),
            LAPISID_MEMORY_READ, 6, 0) == LAPISID_STATUS_OK);
    REQUIRE(fixture.tables[0].entries[0] == (UINT64_C(0x08001000) | UINT64_C(7)) &&
            fixture.tables[1].entries[0] == (UINT64_C(0x08002000) | UINT64_C(7)) &&
            fixture.tables[2].entries[0] == (UINT64_C(0x08003000) | UINT64_C(7)));
    REQUIRE(fixture.tables[3].entries[2] ==
            (UINT64_C(0x00500000) | UINT64_C(5) | pat6 | nx));
    REQUIRE(lapisid_translation_lookup(&fixture.builder, UINT64_C(0x2000),
            LAPISID_MEMORY_READ, &physical) == LAPISID_STATUS_OK &&
            physical == UINT64_C(0x00500000));
    REQUIRE(lapisid_translation_lookup(&fixture.builder, UINT64_C(0x2000),
            LAPISID_MEMORY_EXECUTE, &physical) == LAPISID_STATUS_AUDIT_REQUIRED &&
            physical == UINT64_C(0x00500000));
    REQUIRE(lapisid_translation_lookup(&fixture.builder, UINT64_C(0x2000),
            (lapisid_memory_access)3, &physical) == LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_translation_lookup(&fixture.builder, UINT64_C(0x2000),
            LAPISID_MEMORY_READ, (uint64_t *)0) == LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_translation_builder_audit(&fixture.builder) == LAPISID_STATUS_OK);
    REQUIRE(lapisid_translation_builder_map_4k(&fixture.builder,
            UINT64_C(0x4000), UINT64_C(0x00600000),
            LAPISID_MEMORY_READ | LAPISID_MEMORY_EXECUTE, 8, 0) ==
            LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_translation_builder_map_4k(&fixture.builder,
            UINT64_C(0x4000), UINT64_C(0x00600000),
            LAPISID_MEMORY_READ | LAPISID_MEMORY_EXECUTE, 0, 0) == LAPISID_STATUS_OK);
    /* Read-execute without the W^X audit flag stays non-writable: P/US set,
     * R/W and NX clear. It is never emitted as a W+X page. */
    REQUIRE(fixture.tables[3].entries[4] ==
            (UINT64_C(0x00600000) | UINT64_C(5)));
    REQUIRE(lapisid_translation_builder_audit(&fixture.builder) == LAPISID_STATUS_OK);
    fixture.builder.mappings[1].cache_attribute = 8;
    REQUIRE(lapisid_translation_builder_audit(&fixture.builder) ==
            LAPISID_STATUS_AUDIT_REQUIRED);
    fixture.builder.mappings[1].cache_attribute = 0;
    /* A nonempty unowned allocation must never pass as an empty table. */
    fixture.tables[3].entries[5] = UINT64_C(1);
    REQUIRE(lapisid_translation_builder_audit(&fixture.builder) ==
            LAPISID_STATUS_AUDIT_REQUIRED);
    fixture.tables[3].entries[5] = 0;
    REQUIRE(lapisid_translation_builder_audit(&fixture.builder) == LAPISID_STATUS_OK);
    return 0;
}

/* Regression: an NPT leaf carries the requested write permission. The
 * earlier encoder ORed P/RW/US into every leaf, so read-only pages were
 * emitted guest-writable and an unaudited read-execute request became a
 * W+X page that neither the request gate nor the audit detected. */
static int test_translation_npt_leaf_permissions(void)
{
    static translation_fixture fixture;
    const uint64_t present = UINT64_C(1);
    const uint64_t writable = UINT64_C(1) << 1;
    const uint64_t user = UINT64_C(1) << 2;
    const uint64_t nx = UINT64_C(1) << 63;
    size_t i;
    REQUIRE(setup_translation(&fixture, LAPISID_BACKEND_SVM, 16) == LAPISID_STATUS_OK);
    /* All four GPAs share the three intermediate tables; PAT index 0. */
    REQUIRE(lapisid_translation_builder_map_4k(&fixture.builder,
            UINT64_C(0x1000), UINT64_C(0x00500000),
            LAPISID_MEMORY_READ, 0, 0) == LAPISID_STATUS_OK);
    REQUIRE(lapisid_translation_builder_map_4k(&fixture.builder,
            UINT64_C(0x2000), UINT64_C(0x00600000),
            LAPISID_MEMORY_READ | LAPISID_MEMORY_WRITE, 0, 0) == LAPISID_STATUS_OK);
    REQUIRE(lapisid_translation_builder_map_4k(&fixture.builder,
            UINT64_C(0x3000), UINT64_C(0x00700000),
            LAPISID_MEMORY_READ | LAPISID_MEMORY_EXECUTE, 0, 0) == LAPISID_STATUS_OK);
    REQUIRE(lapisid_translation_builder_map_4k(&fixture.builder,
            UINT64_C(0x5000), UINT64_C(0x00800000),
            LAPISID_MEMORY_READ | LAPISID_MEMORY_WRITE | LAPISID_MEMORY_EXECUTE,
            0, 0) == LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_translation_builder_map_4k(&fixture.builder,
            UINT64_C(0x5000), UINT64_C(0x00800000),
            LAPISID_MEMORY_READ | LAPISID_MEMORY_WRITE | LAPISID_MEMORY_EXECUTE,
            0, 1) == LAPISID_STATUS_OK);
    REQUIRE(fixture.tables[3].entries[1] ==
            (UINT64_C(0x00500000) | present | user | nx));
    REQUIRE(fixture.tables[3].entries[2] ==
            (UINT64_C(0x00600000) | present | writable | user | nx));
    REQUIRE(fixture.tables[3].entries[3] ==
            (UINT64_C(0x00700000) | present | user));
    REQUIRE(fixture.tables[3].entries[5] ==
            (UINT64_C(0x00800000) | present | writable | user));
    /* For every mapping the emitted leaf grants exactly the requested write
     * and execute access, and W+X appears only with the audit flag. */
    for (i = 0; i < fixture.builder.mapping_count; ++i) {
        const lapisid_mapping_record *mapping = &fixture.builder.mappings[i];
        const uint64_t leaf = fixture.tables[3].entries[
            (size_t)((mapping->guest_physical_address >> 12) & UINT64_C(511))];
        const int leaf_writable = (leaf & writable) != 0;
        const int leaf_executable = (leaf & nx) == 0;
        REQUIRE(leaf_writable ==
                ((mapping->permissions & LAPISID_MEMORY_WRITE) != 0));
        REQUIRE(leaf_executable ==
                ((mapping->permissions & LAPISID_MEMORY_EXECUTE) != 0));
        REQUIRE(!(leaf_writable && leaf_executable) ||
                mapping->writable_executable_audited == 1);
    }
    REQUIRE(fixture.builder.mapping_count == 4 &&
            fixture.builder.table_count == 4);
    REQUIRE(lapisid_translation_builder_audit(&fixture.builder) == LAPISID_STATUS_OK);
    /* The audit and lookup compare every owned leaf with its mapping: a leaf
     * made writable or executable behind the builder's back is reported, not
     * accepted as a valid translation. */
    {
        uint64_t spa = UINT64_C(0xfeed);
        const uint64_t read_only = fixture.tables[3].entries[1];
        const uint64_t read_execute = fixture.tables[3].entries[3];
        fixture.tables[3].entries[1] = read_only | writable;
        REQUIRE(lapisid_translation_builder_audit(&fixture.builder) ==
                LAPISID_STATUS_AUDIT_REQUIRED);
        REQUIRE(lapisid_translation_lookup(&fixture.builder, UINT64_C(0x1000),
                LAPISID_MEMORY_READ, &spa) == LAPISID_STATUS_AUDIT_REQUIRED &&
                spa == UINT64_C(0xfeed));
        fixture.tables[3].entries[1] = read_only & ~nx;
        REQUIRE(lapisid_translation_builder_audit(&fixture.builder) ==
                LAPISID_STATUS_AUDIT_REQUIRED);
        fixture.tables[3].entries[1] = read_only;
        fixture.tables[3].entries[3] = read_execute | writable;
        REQUIRE(lapisid_translation_builder_audit(&fixture.builder) ==
                LAPISID_STATUS_AUDIT_REQUIRED);
        REQUIRE(lapisid_translation_lookup(&fixture.builder, UINT64_C(0x3000),
                LAPISID_MEMORY_EXECUTE, &spa) == LAPISID_STATUS_AUDIT_REQUIRED &&
                spa == UINT64_C(0xfeed));
        fixture.tables[3].entries[3] = read_execute;
        REQUIRE(lapisid_translation_builder_audit(&fixture.builder) ==
                LAPISID_STATUS_OK);
        REQUIRE(lapisid_translation_lookup(&fixture.builder, UINT64_C(0x3000),
                LAPISID_MEMORY_EXECUTE, &spa) == LAPISID_STATUS_OK &&
                spa == UINT64_C(0x00700000));
    }
    return 0;
}

static int test_translation_invalidation_policy(void)
{
    lapisid_invalidation_requirement requirement =
        LAPISID_INVALIDATE_ALL_ACTIVE_LPS;
    REQUIRE(lapisid_translation_invalidation_requirement(
            LAPISID_BACKEND_VMX, 0, 0, &requirement) == LAPISID_STATUS_OK &&
            requirement == LAPISID_INVALIDATE_NONE_UNPUBLISHED);
    REQUIRE(lapisid_translation_invalidation_requirement(
            LAPISID_BACKEND_SVM, 0, 0, &requirement) == LAPISID_STATUS_OK &&
            requirement == LAPISID_INVALIDATE_NONE_UNPUBLISHED);
    REQUIRE(lapisid_translation_invalidation_requirement(
            LAPISID_BACKEND_VMX, 1, 1, &requirement) == LAPISID_STATUS_OK &&
            requirement == LAPISID_INVALIDATE_ALL_ACTIVE_LPS);
    REQUIRE(lapisid_translation_invalidation_requirement(
            LAPISID_BACKEND_SVM, 1, 64, &requirement) == LAPISID_STATUS_OK &&
            requirement == LAPISID_INVALIDATE_ALL_ACTIVE_LPS);
    REQUIRE(lapisid_translation_invalidation_requirement(
            LAPISID_BACKEND_VMX, 1, 0, &requirement) ==
            LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_translation_invalidation_requirement(
            LAPISID_BACKEND_VMX, 0, 1, &requirement) ==
            LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_translation_invalidation_requirement(
            LAPISID_BACKEND_VMX, 2, 1, &requirement) ==
            LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_translation_invalidation_requirement(
            LAPISID_BACKEND_VMX, 0, 0,
            (lapisid_invalidation_requirement *)0) ==
            LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_translation_invalidation_requirement(
            (lapisid_backend)0, 0, 0, &requirement) ==
            LAPISID_STATUS_UNSUPPORTED);
    REQUIRE(requirement == LAPISID_INVALIDATE_ALL_ACTIVE_LPS);
    return 0;
}

typedef struct {
    uint32_t visited[4];
    size_t count;
    uint32_t fail_index;
    int fail_once;
} lp_cleanup_log;

static lapisid_status record_lp_cleanup(uint32_t index,
    const lapisid_lp_state *state, void *context)
{
    lp_cleanup_log *log = (lp_cleanup_log *)context;
    if (log->count >= sizeof(log->visited) / sizeof(log->visited[0]) ||
        state->phase == LAPISID_LP_EMPTY ||
        state->immutable_policy == (const void *)0)
        return LAPISID_STATUS_INVALID_ARGUMENT;
    log->visited[log->count++] = index;
    if (index == log->fail_index && log->fail_once) {
        log->fail_once = 0;
        return LAPISID_STATUS_UNSUPPORTED;
    }
    return LAPISID_STATUS_OK;
}

static int test_lp_state_validation(void)
{
    static lapisid_lp_state states[2];
    lapisid_lp_group group;
    lapisid_lp_group group_before;
    lapisid_lp_state states_before[2];
    uint8_t policy = 0x5a;
    REQUIRE(sizeof(lapisid_lp_state) == LAPISID_LP_STATE_CACHE_LINE_BYTES);
    REQUIRE(_Alignof(lapisid_lp_state) == LAPISID_LP_STATE_CACHE_LINE_BYTES);
    REQUIRE(lapisid_lp_group_initialize(states, 2, LAPISID_BACKEND_VMX,
            &policy, UINT64_C(0x9000), &group) == LAPISID_STATUS_OK);
    REQUIRE(group.phase == LAPISID_LP_GROUP_PREPARING &&
            group.prepared_count == 0 && group.active_count == 0 &&
            group.failed_logical_processor == LAPISID_LP_INDEX_UNKNOWN &&
            group.launch_failure == LAPISID_STATUS_OK);
    REQUIRE(states[0].phase == LAPISID_LP_EMPTY &&
            states[1].phase == LAPISID_LP_EMPTY &&
            states[0].immutable_policy == (const void *)0 &&
            states[1].control_page_pa == 0);
    group_before = group;
    memcpy(states_before, states, sizeof(states));
    REQUIRE(lapisid_lp_group_mark_prepared((lapisid_lp_group *)0, 0,
            UINT64_C(0x10000)) == LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_lp_group_mark_prepared(&group, 2,
            UINT64_C(0x10000)) == LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_lp_group_mark_prepared(&group, 0, 0) == LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_lp_group_mark_prepared(&group, 0, 1) == LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_lp_group_mark_prepared(&group, 0,
            UINT64_C(0x9000)) == LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_lp_group_mark_active(&group, 0) == LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_lp_group_mark_active((lapisid_lp_group *)0, 0) == LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_lp_group_mark_active(&group, 2) == LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_lp_group_fail(&group, 0, LAPISID_STATUS_OK) == LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_lp_group_fail(&group, 2,
            LAPISID_STATUS_UNSUPPORTED) == LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_lp_group_rollback(&group, (lapisid_lp_cleanup_fn)0,
            (void *)0) == LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(memcmp(&group, &group_before, sizeof(group)) == 0);
    REQUIRE(memcmp(states, states_before, sizeof(states)) == 0);

    /* Every initialization error leaves both caller-owned outputs untouched. */
    memset(&group, 0xa5, sizeof(group));
    memset(states, 0xa5, sizeof(states));
    group_before = group;
    memcpy(states_before, states, sizeof(states));
    REQUIRE(lapisid_lp_group_initialize((lapisid_lp_state *)0, 2,
            LAPISID_BACKEND_VMX, &policy, UINT64_C(0x9000), &group) == LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_lp_group_initialize(states, 0, LAPISID_BACKEND_VMX,
            &policy, UINT64_C(0x9000), &group) == LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_lp_group_initialize(states, LAPISID_LP_MAX_COUNT + 1u,
            LAPISID_BACKEND_VMX, &policy, UINT64_C(0x9000), &group) == LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_lp_group_initialize(states, 2, LAPISID_BACKEND_VMX,
            (const void *)0, UINT64_C(0x9000), &group) == LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_lp_group_initialize(states, 2, LAPISID_BACKEND_VMX,
            &policy, 0, &group) == LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_lp_group_initialize(states, 2, LAPISID_BACKEND_VMX,
            &policy, UINT64_C(0x9001), &group) == LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_lp_group_initialize(states, 2, LAPISID_BACKEND_VMX,
            &policy, UINT64_C(0x9000), (lapisid_lp_group *)0) == LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_lp_group_initialize(
            (lapisid_lp_state *)(void *)((uint8_t *)states + 1), 2,
            LAPISID_BACKEND_VMX, &policy, UINT64_C(0x9000), &group) == LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_lp_group_initialize(states, 2, (lapisid_backend)0,
            &policy, UINT64_C(0x9000), &group) == LAPISID_STATUS_UNSUPPORTED);
    REQUIRE(memcmp(&group, &group_before, sizeof(group)) == 0);
    REQUIRE(memcmp(states, states_before, sizeof(states)) == 0);
    return 0;
}

static int test_lp_state_partial_rollback(void)
{
    static lapisid_lp_state states[3];
    lapisid_lp_group group;
    lapisid_lp_group before;
    lp_cleanup_log log;
    uint8_t policy = 0x5a;
    uint32_t i;
    memset(&log, 0, sizeof(log));
    log.fail_index = UINT32_MAX;
    REQUIRE(lapisid_lp_group_initialize(states, 3, LAPISID_BACKEND_SVM,
            &policy, UINT64_C(0x20000), &group) == LAPISID_STATUS_OK);
    REQUIRE(lapisid_lp_group_mark_prepared(&group, 0,
            UINT64_C(0x30000)) == LAPISID_STATUS_OK);
    REQUIRE(states[0].phase == LAPISID_LP_PREPARED &&
            states[0].immutable_policy == &policy &&
            states[0].translation_root_pa == UINT64_C(0x20000));
    before = group;
    REQUIRE(lapisid_lp_group_mark_prepared(&group, 1,
            UINT64_C(0x30000)) == LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_lp_group_mark_prepared(&group, 0,
            UINT64_C(0x31000)) == LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(memcmp(&group, &before, sizeof(group)) == 0);
    REQUIRE(lapisid_lp_group_mark_prepared(&group, 1,
            UINT64_C(0x31000)) == LAPISID_STATUS_OK);
    REQUIRE(lapisid_lp_group_mark_active(&group, 0) == LAPISID_STATUS_OK);
    REQUIRE(group.phase == LAPISID_LP_GROUP_PREPARING &&
            group.prepared_count == 2 && group.active_count == 1);
    REQUIRE(lapisid_lp_group_fail(&group, 1,
            LAPISID_STATUS_UNSUPPORTED) == LAPISID_STATUS_OK);
    REQUIRE(lapisid_lp_group_mark_active(&group, 1) == LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_lp_group_rollback(&group, record_lp_cleanup, &log) == LAPISID_STATUS_OK);
    REQUIRE(log.count == 2 && log.visited[0] == 1 && log.visited[1] == 0);
    REQUIRE(group.phase == LAPISID_LP_GROUP_ROLLED_BACK &&
            group.launch_failure == LAPISID_STATUS_UNSUPPORTED &&
            group.failed_logical_processor == 1 &&
            group.prepared_count == 0 && group.active_count == 0);
    for (i = 0; i < 3; ++i) {
        REQUIRE(states[i].phase == LAPISID_LP_EMPTY &&
                states[i].control_page_pa == 0 &&
                states[i].translation_root_pa == 0 &&
                states[i].immutable_policy == (const void *)0);
    }
    REQUIRE(lapisid_lp_group_rollback(&group, record_lp_cleanup, &log) == LAPISID_STATUS_OK);
    REQUIRE(log.count == 2);
    return 0;
}

static int test_lp_state_all_lp_rollback_and_retry(void)
{
    static lapisid_lp_state states[3];
    lapisid_lp_group group;
    lp_cleanup_log log;
    uint8_t policy = 0x5a;
    uint32_t i;
    memset(&log, 0, sizeof(log));
    log.fail_index = 1;
    log.fail_once = 1;
    REQUIRE(lapisid_lp_group_initialize(states, 3, LAPISID_BACKEND_VMX,
            &policy, UINT64_C(0x40000), &group) == LAPISID_STATUS_OK);
    for (i = 0; i < 3; ++i) {
        REQUIRE(lapisid_lp_group_mark_prepared(&group, i,
                UINT64_C(0x50000) + UINT64_C(0x1000) * i) == LAPISID_STATUS_OK);
        REQUIRE(lapisid_lp_group_mark_active(&group, i) == LAPISID_STATUS_OK);
    }
    REQUIRE(group.phase == LAPISID_LP_GROUP_ACTIVE &&
            group.prepared_count == 3 && group.active_count == 3);
    for (i = 0; i < 3; ++i) {
        REQUIRE(states[i].immutable_policy == &policy &&
                states[i].translation_root_pa == UINT64_C(0x40000));
    }
    REQUIRE(lapisid_lp_group_fail(&group, LAPISID_LP_INDEX_UNKNOWN,
            LAPISID_STATUS_UNSUPPORTED) == LAPISID_STATUS_OK);
    /* LP 1 fails cleanup; LP 2 and LP 0 must still be visited and released. */
    REQUIRE(lapisid_lp_group_rollback(&group, record_lp_cleanup, &log) ==
            LAPISID_STATUS_UNSUPPORTED);
    REQUIRE(log.count == 3 && log.visited[0] == 2 &&
            log.visited[1] == 1 && log.visited[2] == 0);
    REQUIRE(group.phase == LAPISID_LP_GROUP_ROLLBACK_FAILED &&
            group.launch_failure == LAPISID_STATUS_UNSUPPORTED &&
            group.failed_logical_processor == LAPISID_LP_INDEX_UNKNOWN &&
            group.prepared_count == 1 && group.active_count == 1);
    REQUIRE(states[0].phase == LAPISID_LP_EMPTY &&
            states[2].phase == LAPISID_LP_EMPTY &&
            states[1].phase == LAPISID_LP_CLEANUP_FAILED &&
            states[1].control_page_pa == UINT64_C(0x51000));
    /* A later failure report cannot erase the original failure attribution. */
    REQUIRE(lapisid_lp_group_fail(&group, 0,
            LAPISID_STATUS_AUDIT_REQUIRED) == LAPISID_STATUS_OK);
    REQUIRE(group.launch_failure == LAPISID_STATUS_UNSUPPORTED &&
            group.failed_logical_processor == LAPISID_LP_INDEX_UNKNOWN);
    memset(&log, 0, sizeof(log));
    log.fail_index = UINT32_MAX;
    REQUIRE(lapisid_lp_group_rollback(&group, record_lp_cleanup, &log) == LAPISID_STATUS_OK);
    REQUIRE(log.count == 1 && log.visited[0] == 1);
    REQUIRE(group.phase == LAPISID_LP_GROUP_ROLLED_BACK &&
            group.prepared_count == 0 && group.active_count == 0 &&
            states[1].phase == LAPISID_LP_EMPTY &&
            states[1].immutable_policy == (const void *)0 &&
            states[1].control_page_pa == 0 && states[1].translation_root_pa == 0);
    return 0;
}

typedef struct {
    uint32_t fail_mask;
    size_t calls;
} lp_mask_cleanup;

/* Cleanup whose result is chosen per LP: bit i of fail_mask fails LP i. */
static lapisid_status mask_lp_cleanup(uint32_t index,
    const lapisid_lp_state *state, void *context)
{
    lp_mask_cleanup *control = (lp_mask_cleanup *)context;
    if (index >= 32u || state->phase == LAPISID_LP_EMPTY ||
        state->immutable_policy == (const void *)0)
        return LAPISID_STATUS_INVALID_ARGUMENT;
    control->calls++;
    if (((control->fail_mask >> index) & 1u) != 0u)
        return LAPISID_STATUS_UNSUPPORTED;
    return LAPISID_STATUS_OK;
}

/* Regression: an LP whose cleanup failed while ACTIVE keeps counting in
 * active_count until a later cleanup of it succeeds. The earlier rollback
 * lost that fact when it rewrote the phase to CLEANUP_FAILED, so a retry
 * that released such an LP while another LP failed again left active_count
 * too high. Releasing a prepared-only LP must not decrement it either. */
static int test_lp_state_retry_keeps_active_count(void)
{
    static lapisid_lp_state states[3];
    lapisid_lp_group group;
    lp_mask_cleanup control;
    uint8_t policy = 0x5a;
    uint32_t i;
    memset(&control, 0, sizeof(control));
    REQUIRE(lapisid_lp_group_initialize(states, 3, LAPISID_BACKEND_SVM,
            &policy, UINT64_C(0x60000), &group) == LAPISID_STATUS_OK);
    for (i = 0; i < 3; ++i) {
        REQUIRE(lapisid_lp_group_mark_prepared(&group, i,
                UINT64_C(0x70000) + UINT64_C(0x1000) * i) == LAPISID_STATUS_OK);
    }
    /* LP 0 and LP 1 were launched; LP 2 was only prepared. */
    REQUIRE(lapisid_lp_group_mark_active(&group, 0) == LAPISID_STATUS_OK);
    REQUIRE(lapisid_lp_group_mark_active(&group, 1) == LAPISID_STATUS_OK);
    REQUIRE(group.prepared_count == 3 && group.active_count == 2);
    REQUIRE(lapisid_lp_group_fail(&group, 2,
            LAPISID_STATUS_UNSUPPORTED) == LAPISID_STATUS_OK);
    /* Pass 1: every cleanup fails and every resource is retained. */
    control.fail_mask = 0x7u;
    REQUIRE(lapisid_lp_group_rollback(&group, mask_lp_cleanup, &control) ==
            LAPISID_STATUS_UNSUPPORTED);
    REQUIRE(group.phase == LAPISID_LP_GROUP_ROLLBACK_FAILED &&
            group.prepared_count == 3 && group.active_count == 2);
    for (i = 0; i < 3; ++i)
        REQUIRE(states[i].phase == LAPISID_LP_CLEANUP_FAILED);
    /* Pass 1b: every cleanup fails again. Records already in CLEANUP_FAILED
     * keep their launch history: LP 2 never ran, so it is still not active. */
    REQUIRE(lapisid_lp_group_rollback(&group, mask_lp_cleanup, &control) ==
            LAPISID_STATUS_UNSUPPORTED);
    REQUIRE(group.phase == LAPISID_LP_GROUP_ROLLBACK_FAILED &&
            group.prepared_count == 3 && group.active_count == 2);
    REQUIRE(states[0].rollback_was_active != 0u &&
            states[1].rollback_was_active != 0u &&
            states[2].rollback_was_active == 0u);
    /* Pass 2: LP 2 (prepared only) and LP 1 (was active) are released while
     * LP 0 (was active) fails again: one prepared and active LP remains. */
    control.fail_mask = 0x1u;
    REQUIRE(lapisid_lp_group_rollback(&group, mask_lp_cleanup, &control) ==
            LAPISID_STATUS_UNSUPPORTED);
    REQUIRE(states[0].phase == LAPISID_LP_CLEANUP_FAILED &&
            states[0].control_page_pa == UINT64_C(0x70000) &&
            states[1].phase == LAPISID_LP_EMPTY &&
            states[2].phase == LAPISID_LP_EMPTY);
    REQUIRE(group.phase == LAPISID_LP_GROUP_ROLLBACK_FAILED &&
            group.prepared_count == 1 && group.active_count == 1);
    /* Pass 3: the last LP is released; the group is rolled back with both
     * counters at zero and the first launch failure still on LP 2. */
    control.fail_mask = 0;
    REQUIRE(lapisid_lp_group_rollback(&group, mask_lp_cleanup, &control) ==
            LAPISID_STATUS_OK);
    REQUIRE(group.phase == LAPISID_LP_GROUP_ROLLED_BACK &&
            group.prepared_count == 0 && group.active_count == 0 &&
            group.launch_failure == LAPISID_STATUS_UNSUPPORTED &&
            group.failed_logical_processor == 2);
    for (i = 0; i < 3; ++i) {
        REQUIRE(states[i].phase == LAPISID_LP_EMPTY &&
                states[i].control_page_pa == 0 &&
                states[i].immutable_policy == (const void *)0);
    }
    REQUIRE(control.calls == 3u + 3u + 3u + 1u);
    return 0;
}

/* SVM capability gate. Register values are synthetic except model-level
 * facts of the lab processor model (Family 19h Model 21h stepping 2,
 * signature 00A20F12h): they are the same on every part of that model and
 * carry no host identity. The fixture is written with literals, not with the
 * svm_capability.h macros, so a wrong macro cannot move the input together
 * with the check. The microcode revision is synthetic; the real one is bound
 * by the authenticated profile. */
static lapisid_cpuid_reference_profile svm_profile;
static lapisid_svm_lp_capture svm_captures[LAPISID_LP_MAX_COUNT];

static void svm_test_profile(void)
{
    static const char vendor[13] = "AuthenticAMD";
    memset(&svm_profile, 0, sizeof(svm_profile));
    memcpy(svm_profile.model.vendor_id, vendor, 12);
    svm_profile.model.signature = UINT32_C(0x00a20f12);
    svm_profile.model.microcode_revision = UINT32_C(0x0a2012f0);
    svm_profile.model.backend = LAPISID_BACKEND_SVM;
    svm_profile.leaf0.eax = UINT32_C(0x10);
    svm_profile.leaf0.ebx = UINT32_C(0x68747541);
    svm_profile.leaf0.ecx = UINT32_C(0x444d4163);
    svm_profile.leaf0.edx = UINT32_C(0x69746e65);
    /* Fn0000_0001 of the model as an OS reports it: CLFLUSH 8 quadwords and
     * 16 logical processors in EBX, OSXSAVE (ECX bit 27) set. */
    svm_profile.leaf1.eax = svm_profile.model.signature;
    svm_profile.leaf1.ebx = UINT32_C(0x00100800);
    svm_profile.leaf1.ecx = UINT32_C(0x7ef8320b);
    svm_profile.leaf1.edx = UINT32_C(0x178bfbff);
    /* Profile v2: sixteen LPs, NC 15 and ApicIdSize 4 (Fn8000_0008_ECX
     * 400Fh), the lab model. */
    svm_profile.topology.logical_processor_count = 16;
    svm_profile.topology.address_leaf_ecx = UINT32_C(0x0000400f);
}

/* count LPs in packages of threads LPs: Fn8000_0008_ECX holds NC =
 * threads - 1 and the given ApicIdSize, and the profile's Fn0000_0001
 * states the package as Vol. 3 Table E-5 does: HTT set and
 * LogicalProcessorCount = threads (EBX[23:16]) for two or more threads, HTT
 * clear for one (LogicalProcessorCount is then reserved; 16 is left there).
 * The profile's topology (v2) is all count LPs with that Fn8000_0008_ECX.
 * LP i has initial APIC ID i & FFh and x2APIC ID i. Before an OS sets
 * CR4.OSXSAVE, leaf 1 ECX lacks bit 27. */
static void svm_test_packages(uint32_t count, uint32_t threads,
                              uint32_t apic_id_size)
{
    uint32_t i;
    svm_profile.topology.logical_processor_count = count;
    svm_profile.topology.address_leaf_ecx = (apic_id_size << 12) | (threads - 1u);
    if (threads > 1u) {
        svm_profile.leaf1.ebx = ((threads & 0xffu) << 16) | UINT32_C(0x00000800);
        svm_profile.leaf1.edx = UINT32_C(0x178bfbff);
    } else {
        svm_profile.leaf1.ebx = UINT32_C(0x00100800);
        svm_profile.leaf1.edx = UINT32_C(0x078bfbff);
    }
    for (i = 0; i < count; ++i) {
        lapisid_svm_lp_capture *capture = &svm_captures[i];
        memset(capture, 0, sizeof(*capture));
        capture->leaf0 = svm_profile.leaf0;
        capture->leaf1 = svm_profile.leaf1;
        capture->leaf1.ebx = ((i & 0xffu) << 24) | svm_profile.leaf1.ebx;
        capture->leaf1.ecx = UINT32_C(0x76f8320b);
        capture->ext_leaf0.eax = UINT32_C(0x80000023);
        capture->ext_leaf0.ebx = svm_profile.leaf0.ebx;
        capture->ext_leaf0.ecx = svm_profile.leaf0.ecx;
        capture->ext_leaf0.edx = svm_profile.leaf0.edx;
        capture->ext_leaf1.eax = UINT32_C(0x00a20f12);
        capture->ext_leaf1.ecx = UINT32_C(0x00000005); /* SVM (2), LahfSahf (0) */
        capture->address_leaf.eax = UINT32_C(0x00003030);
        capture->address_leaf.ecx = (apic_id_size << 12) | (threads - 1u);
        capture->svm_leaf.eax = 1;
        capture->svm_leaf.ebx = UINT32_C(0x8000);
        /* NP (0), SVML (2), NRIPS (3), VmcbClean (5), FlushByAsid (6),
         * DecodeAssists (7) and bit 11, which is reserved in APM Vol. 3
         * rev. 3.39 but reported set by Family 19h Model 21h; reserved bits
         * must not cause rejection. */
        capture->svm_leaf.edx = UINT32_C(0x000008ed);
        capture->memory_encryption_leaf.eax = UINT32_C(0x00000001); /* SME */
        /* PhysAddrReduction 5 (EBX[11:6]) and C-bit 51 (EBX[5:0]). */
        capture->memory_encryption_leaf.ebx = (UINT32_C(5) << 6) | UINT32_C(51);
        capture->vm_cr = UINT64_C(0x8); /* LOCK */
        capture->efer = UINT64_C(0xd01);
        capture->syscfg = 0;
        capture->microcode_revision = svm_profile.model.microcode_revision;
        capture->x2apic_id = i;
    }
}

/* count LPs in one package of count threads, or in 128-thread packages
 * above 128 LPs, with the smallest ApicIdSize that holds a package. Sixteen
 * LPs are the lab model: NC 15, ApicIdSize 4 (Fn8000_0008_ECX 400Fh). */
static void svm_test_captures(uint32_t count)
{
    const uint32_t threads = count < 128u ? count : 128u;
    uint32_t apic_id_size = 0;
    while ((UINT32_C(1) << apic_id_size) < threads)
        ++apic_id_size;
    svm_test_packages(count, threads, apic_id_size);
}

/* Requires the given failure, with and without a report, and no write to
 * the capability output. */
static int svm_gate_fails(uint32_t count, lapisid_status status,
                          lapisid_svm_gate_reason reason, uint32_t lp)
{
    lapisid_svm_capability capability;
    lapisid_svm_capability sentinel;
    lapisid_svm_gate_report report;
    memset(&capability, 0xa5, sizeof(capability));
    memcpy(&sentinel, &capability, sizeof(sentinel));
    report.reason = (lapisid_svm_gate_reason)99;
    report.logical_processor_index = UINT32_C(0x1234);
    REQUIRE(lapisid_svm_capability_evaluate(&svm_profile, svm_captures, count,
            &capability, &report) == status);
    REQUIRE(report.reason == reason && report.logical_processor_index == lp);
    REQUIRE(memcmp(&capability, &sentinel, sizeof(capability)) == 0);
    REQUIRE(lapisid_svm_capability_evaluate(&svm_profile, svm_captures, count,
            &capability, (lapisid_svm_gate_report *)0) == status);
    REQUIRE(memcmp(&capability, &sentinel, sizeof(capability)) == 0);
    return 0;
}

static int svm_gate_passes(uint32_t count, lapisid_svm_capability *capability)
{
    lapisid_svm_gate_report report;
    report.reason = (lapisid_svm_gate_reason)99;
    report.logical_processor_index = 0;
    REQUIRE(lapisid_svm_capability_evaluate(&svm_profile, svm_captures, count,
            capability, &report) == LAPISID_STATUS_OK);
    REQUIRE(report.reason == LAPISID_SVM_GATE_OK &&
            report.logical_processor_index == LAPISID_LP_INDEX_UNKNOWN);
    return 0;
}

static int test_svm_capability_gate(void)
{
    static lapisid_svm_lp_capture captures_before[16];
    lapisid_cpuid_reference_profile profile_before;
    lapisid_svm_capability capability;
    lapisid_svm_capability sentinel;
    lapisid_svm_gate_report report;
    struct {
        lapisid_svm_capability capability;
        lapisid_svm_gate_report report;
    } adjacent;
    uint32_t i;
    svm_test_profile();
    svm_test_captures(16);
    /* Sixteen uniform LPs, as on the lab processor. Inputs stay unchanged. */
    memcpy(captures_before, svm_captures, sizeof(captures_before));
    memcpy(&profile_before, &svm_profile, sizeof(profile_before));
    memset(&capability, 0, sizeof(capability));
    REQUIRE(svm_gate_passes(16, &capability) == 0);
    REQUIRE(capability.logical_processor_count == 16 &&
            capability.svm_revision == 1 && capability.asid_count == 0x8000u &&
            capability.svm_feature_ecx == 0 &&
            capability.svm_feature_edx == svm_captures[0].svm_leaf.edx &&
            capability.physical_address_bits == 48 &&
            capability.effective_physical_address_bits == 48 &&
            capability.guest_physical_address_bits == 48 &&
            capability.memory_encryption_enabled == 0 &&
            capability.c_bit_position == 0 &&
            capability.npt_change_tlb_control ==
                LAPISID_SVM_TLB_CONTROL_FLUSH_GUEST);
    REQUIRE(memcmp(captures_before, svm_captures, sizeof(captures_before)) == 0);
    REQUIRE(memcmp(&profile_before, &svm_profile, sizeof(profile_before)) == 0);
    REQUIRE(lapisid_svm_capability_evaluate(&svm_profile, svm_captures, 16,
            &capability, (lapisid_svm_gate_report *)0) == LAPISID_STATUS_OK);
    /* SME enabled: the top PhysAddrReduction bits stop being address bits
     * (APM sections 7.10.1 and 7.10.2). */
    for (i = 0; i < 16; ++i)
        svm_captures[i].syscfg = LAPISID_SYSCFG_MEM_ENCRYPTION_MODE_EN;
    REQUIRE(svm_gate_passes(16, &capability) == 0);
    REQUIRE(capability.physical_address_bits == 48 &&
            capability.effective_physical_address_bits == 43 &&
            capability.memory_encryption_enabled == 1 &&
            capability.c_bit_position == 51);
    /* Without FlushByAsid, 01h (entire TLB) is the only flush encoding; 03h
     * and 07h need FlushByAsid (section 15.16.1, Table 15-9). */
    svm_test_captures(16);
    for (i = 0; i < 16; ++i)
        svm_captures[i].svm_leaf.edx &= ~LAPISID_SVM_EDX_FLUSH_BY_ASID;
    REQUIRE(svm_gate_passes(16, &capability) == 0);
    REQUIRE(capability.npt_change_tlb_control ==
            LAPISID_SVM_TLB_CONTROL_FLUSH_ALL);
    /* Boundaries that remain valid: GuestPhysAddrSize, NASID 2, 52 bits,
     * reserved CPUID bits, and Fn8000_000A as the last extended leaf while
     * memory encryption is off. */
    svm_test_captures(16);
    for (i = 0; i < 16; ++i) {
        svm_captures[i].address_leaf.eax = UINT32_C(0x00283034);
        svm_captures[i].svm_leaf.ebx = 2;
        svm_captures[i].svm_leaf.edx |= UINT32_C(1) << 31;
        svm_captures[i].ext_leaf0.eax = UINT32_C(0x8000000a);
    }
    REQUIRE(svm_gate_passes(16, &capability) == 0);
    REQUIRE(capability.physical_address_bits == 52 &&
            capability.effective_physical_address_bits == 52 &&
            capability.guest_physical_address_bits == 40 &&
            capability.asid_count == 2);
    /* Fields documented as per-LP may differ: OSXSAVE, which the captures
     * clear and the profile sets, and APIC. The APIC ID differs on every
     * LP already. */
    svm_test_captures(16);
    svm_captures[5].leaf1.ecx ^= UINT32_C(1) << 27;
    svm_captures[5].leaf1.edx ^= UINT32_C(1) << 9;
    REQUIRE(svm_gate_passes(16, &capability) == 0);
    /* LP count boundaries. */
    svm_test_captures(LAPISID_LP_MAX_COUNT);
    REQUIRE(svm_gate_passes(LAPISID_LP_MAX_COUNT, &capability) == 0);
    REQUIRE(capability.logical_processor_count == LAPISID_LP_MAX_COUNT);
    REQUIRE(svm_gate_fails(LAPISID_LP_MAX_COUNT + 1u,
            LAPISID_STATUS_INVALID_ARGUMENT, LAPISID_SVM_GATE_INVALID_ARGUMENT,
            LAPISID_LP_INDEX_UNKNOWN) == 0);
    REQUIRE(svm_gate_fails(0, LAPISID_STATUS_INVALID_ARGUMENT,
            LAPISID_SVM_GATE_INVALID_ARGUMENT, LAPISID_LP_INDEX_UNKNOWN) == 0);
    /* NULL arguments. */
    svm_test_captures(16);
    memset(&capability, 0xa5, sizeof(capability));
    memcpy(&sentinel, &capability, sizeof(sentinel));
    REQUIRE(lapisid_svm_capability_evaluate(
            (const lapisid_cpuid_reference_profile *)0, svm_captures, 16,
            &capability, &report) == LAPISID_STATUS_INVALID_ARGUMENT &&
            report.reason == LAPISID_SVM_GATE_INVALID_ARGUMENT &&
            report.logical_processor_index == LAPISID_LP_INDEX_UNKNOWN);
    REQUIRE(lapisid_svm_capability_evaluate(&svm_profile,
            (const lapisid_svm_lp_capture *)0, 16, &capability, &report) ==
            LAPISID_STATUS_INVALID_ARGUMENT &&
            report.reason == LAPISID_SVM_GATE_INVALID_ARGUMENT);
    REQUIRE(lapisid_svm_capability_evaluate(&svm_profile, svm_captures, 16,
            (lapisid_svm_capability *)0, &report) ==
            LAPISID_STATUS_INVALID_ARGUMENT &&
            report.reason == LAPISID_SVM_GATE_INVALID_ARGUMENT);
    REQUIRE(memcmp(&capability, &sentinel, sizeof(capability)) == 0);
    /* Overlapping outputs are rejected before anything is written. */
    REQUIRE(lapisid_svm_capability_evaluate(&svm_profile, svm_captures, 16,
            &capability, (lapisid_svm_gate_report *)(void *)&capability) ==
            LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(memcmp(&capability, &sentinel, sizeof(capability)) == 0);
    memcpy(captures_before, svm_captures, sizeof(captures_before));
    memcpy(&profile_before, &svm_profile, sizeof(profile_before));
    REQUIRE(lapisid_svm_capability_evaluate(&svm_profile, svm_captures, 16,
            &capability, (lapisid_svm_gate_report *)(void *)&svm_captures[3]) ==
            LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_svm_capability_evaluate(&svm_profile, svm_captures, 16,
            &capability,
            (lapisid_svm_gate_report *)(void *)&svm_profile.interface_responses[7]) ==
            LAPISID_STATUS_INVALID_ARGUMENT);
    report.reason = (lapisid_svm_gate_reason)99;
    REQUIRE(lapisid_svm_capability_evaluate(&svm_profile, svm_captures, 16,
            (lapisid_svm_capability *)(void *)&svm_captures[2], &report) ==
            LAPISID_STATUS_INVALID_ARGUMENT &&
            report.reason == LAPISID_SVM_GATE_INVALID_ARGUMENT);
    REQUIRE(lapisid_svm_capability_evaluate(&svm_profile, svm_captures, 16,
            (lapisid_svm_capability *)(void *)&svm_profile.interface_responses[9],
            &report) == LAPISID_STATUS_INVALID_ARGUMENT &&
            report.reason == LAPISID_SVM_GATE_INVALID_ARGUMENT);
    REQUIRE(memcmp(captures_before, svm_captures, sizeof(captures_before)) == 0);
    REQUIRE(memcmp(&profile_before, &svm_profile, sizeof(profile_before)) == 0);
    /* Adjacent, non-overlapping outputs are accepted. */
    REQUIRE(lapisid_svm_capability_evaluate(&svm_profile, svm_captures, 16,
            &adjacent.capability, &adjacent.report) == LAPISID_STATUS_OK &&
            adjacent.report.reason == LAPISID_SVM_GATE_OK &&
            adjacent.capability.logical_processor_count == 16);
    /* Profile-level failures carry no LP index. */
    svm_profile.leaf0.eax = 0;
    REQUIRE(svm_gate_fails(16, LAPISID_STATUS_INVALID_ARGUMENT,
            LAPISID_SVM_GATE_PROFILE_INVALID, LAPISID_LP_INDEX_UNKNOWN) == 0);
    svm_test_profile();
    svm_profile.model.signature++;
    REQUIRE(svm_gate_fails(16, LAPISID_STATUS_UNSUPPORTED,
            LAPISID_SVM_GATE_PROFILE_INVALID, LAPISID_LP_INDEX_UNKNOWN) == 0);
    svm_test_profile();
    svm_profile.model.backend = LAPISID_BACKEND_VMX;
    REQUIRE(svm_gate_fails(16, LAPISID_STATUS_UNSUPPORTED,
            LAPISID_SVM_GATE_PROFILE_NOT_SVM, LAPISID_LP_INDEX_UNKNOWN) == 0);
    svm_test_profile();
    memcpy(svm_profile.model.vendor_id, "GenuineIntel", 12);
    svm_profile.leaf0.ebx = UINT32_C(0x756e6547);
    svm_profile.leaf0.ecx = UINT32_C(0x6c65746e);
    svm_profile.leaf0.edx = UINT32_C(0x49656e69);
    REQUIRE(lapisid_reference_profile_validate(&svm_profile) == LAPISID_STATUS_OK);
    REQUIRE(svm_gate_fails(16, LAPISID_STATUS_UNSUPPORTED,
            LAPISID_SVM_GATE_VENDOR_NOT_AMD, LAPISID_LP_INDEX_UNKNOWN) == 0);
    svm_test_profile();
    return 0;
}

/* Every LP-local rule, applied to LP 5 of eight LPs, and the uniformity
 * rule. The first failing LP in ascending order is reported. */
#define SVM_LP_CASE(mutation, status, reason) do { \
    svm_test_captures(8); mutation; \
    REQUIRE(svm_gate_fails(8, status, reason, 5) == 0); \
} while (0)

static int test_svm_capability_gate_per_lp(void)
{
    const lapisid_status unsupported = LAPISID_STATUS_UNSUPPORTED;
    const lapisid_status audit = LAPISID_STATUS_AUDIT_REQUIRED;
    lapisid_svm_lp_capture *lp5 = &svm_captures[5];
    svm_test_profile();
    SVM_LP_CASE(lp5->leaf1.ecx |= UINT32_C(0x80000000), audit,
                LAPISID_SVM_GATE_HYPERVISOR_PRESENT);
    SVM_LP_CASE(lp5->microcode_revision++, unsupported,
                LAPISID_SVM_GATE_MODEL_MISMATCH);
    SVM_LP_CASE(lp5->leaf1.eax++, unsupported, LAPISID_SVM_GATE_MODEL_MISMATCH);
    SVM_LP_CASE(lp5->leaf0.ebx ^= 1u, unsupported,
                LAPISID_SVM_GATE_MODEL_MISMATCH);
    SVM_LP_CASE(lp5->ext_leaf0.ecx ^= 1u, unsupported,
                LAPISID_SVM_GATE_MODEL_MISMATCH);
    SVM_LP_CASE(lp5->ext_leaf0.eax = UINT32_C(0x80000009), unsupported,
                LAPISID_SVM_GATE_LEAF_RANGE);
    SVM_LP_CASE(lp5->ext_leaf0.eax = UINT32_C(0x80010000), unsupported,
                LAPISID_SVM_GATE_LEAF_RANGE);
    SVM_LP_CASE(lp5->ext_leaf1.ecx &= ~LAPISID_CPUID_EXT1_ECX_SVM, unsupported,
                LAPISID_SVM_GATE_SVM_NOT_AVAILABLE);
    SVM_LP_CASE(lp5->vm_cr |= UINT64_C(1) << 5, audit,
                LAPISID_SVM_GATE_VM_CR_RESERVED);
    SVM_LP_CASE(lp5->vm_cr |= UINT64_C(1) << 63, audit,
                LAPISID_SVM_GATE_VM_CR_RESERVED);
    SVM_LP_CASE(lp5->vm_cr |= LAPISID_VM_CR_SVMDIS, unsupported,
                LAPISID_SVM_GATE_DISABLED_WITH_KEY);
    SVM_LP_CASE((lp5->vm_cr |= LAPISID_VM_CR_SVMDIS,
                 lp5->svm_leaf.edx &= ~LAPISID_SVM_EDX_SVML), unsupported,
                LAPISID_SVM_GATE_DISABLED_BY_FIRMWARE);
    SVM_LP_CASE(lp5->efer |= LAPISID_EFER_SVME, audit,
                LAPISID_SVM_GATE_ALREADY_ENABLED);
    SVM_LP_CASE(lp5->syscfg |= LAPISID_SYSCFG_SECURE_NESTED_PAGING_EN, audit,
                LAPISID_SVM_GATE_SECURE_NESTED_PAGING);
    SVM_LP_CASE(lp5->syscfg |= LAPISID_SYSCFG_VMPL_EN, audit,
                LAPISID_SVM_GATE_SECURE_NESTED_PAGING);
    SVM_LP_CASE(lp5->syscfg |= LAPISID_SYSCFG_HOST_MULTI_KEY_EN, audit,
                LAPISID_SVM_GATE_SECURE_NESTED_PAGING);
    SVM_LP_CASE((lp5->syscfg |= LAPISID_SYSCFG_MEM_ENCRYPTION_MODE_EN,
                 lp5->memory_encryption_leaf.eax &= ~LAPISID_SME_EAX_SME),
                audit, LAPISID_SVM_GATE_MEMORY_ENCRYPTION_INCONSISTENT);
    SVM_LP_CASE((lp5->syscfg |= LAPISID_SYSCFG_MEM_ENCRYPTION_MODE_EN,
                 lp5->ext_leaf0.eax = UINT32_C(0x8000001e)),
                audit, LAPISID_SVM_GATE_MEMORY_ENCRYPTION_INCONSISTENT);
    SVM_LP_CASE(lp5->svm_leaf.edx &= ~LAPISID_SVM_EDX_NP, unsupported,
                LAPISID_SVM_GATE_NESTED_PAGING_MISSING);
    SVM_LP_CASE(lp5->svm_leaf.edx &= ~LAPISID_SVM_EDX_NRIPS, unsupported,
                LAPISID_SVM_GATE_NRIP_SAVE_MISSING);
    SVM_LP_CASE(lp5->svm_leaf.ebx = 1, unsupported,
                LAPISID_SVM_GATE_ASID_UNAVAILABLE);
    SVM_LP_CASE(lp5->svm_leaf.ebx = 0, unsupported,
                LAPISID_SVM_GATE_ASID_UNAVAILABLE);
    SVM_LP_CASE(lp5->address_leaf.eax = UINT32_C(0x00003000), unsupported,
                LAPISID_SVM_GATE_ADDRESS_WIDTH_INVALID);
    SVM_LP_CASE(lp5->address_leaf.eax = UINT32_C(0x00003035), unsupported,
                LAPISID_SVM_GATE_ADDRESS_WIDTH_INVALID);
    SVM_LP_CASE(lp5->address_leaf.eax = UINT32_C(0x00353030), unsupported,
                LAPISID_SVM_GATE_ADDRESS_WIDTH_INVALID);
    SVM_LP_CASE((lp5->syscfg |= LAPISID_SYSCFG_MEM_ENCRYPTION_MODE_EN,
                 lp5->memory_encryption_leaf.ebx =
                     (UINT32_C(48) << 6) | UINT32_C(51)),
                audit, LAPISID_SVM_GATE_MEMORY_ENCRYPTION_INCONSISTENT);
    /* A defined reduction that leaves no address bit. */
    SVM_LP_CASE((lp5->syscfg |= LAPISID_SYSCFG_MEM_ENCRYPTION_MODE_EN,
                 lp5->address_leaf.eax = UINT32_C(0x00003005)),
                unsupported, LAPISID_SVM_GATE_ADDRESS_WIDTH_INVALID);
    /* Uniformity: every compared register, reserved bits included. */
    SVM_LP_CASE(lp5->svm_leaf.edx ^= LAPISID_SVM_EDX_DECODE_ASSISTS,
                unsupported, LAPISID_SVM_GATE_LP_NOT_UNIFORM);
    SVM_LP_CASE(lp5->svm_leaf.edx |= UINT32_C(1) << 31, unsupported,
                LAPISID_SVM_GATE_LP_NOT_UNIFORM);
    SVM_LP_CASE(lp5->svm_leaf.ebx = UINT32_C(0x4000), unsupported,
                LAPISID_SVM_GATE_LP_NOT_UNIFORM);
    SVM_LP_CASE(lp5->vm_cr = 0, unsupported, LAPISID_SVM_GATE_LP_NOT_UNIFORM);
    SVM_LP_CASE(lp5->syscfg |= UINT64_C(1) << 18, unsupported,
                LAPISID_SVM_GATE_LP_NOT_UNIFORM);
    SVM_LP_CASE(lp5->syscfg |= LAPISID_SYSCFG_MEM_ENCRYPTION_MODE_EN,
                unsupported, LAPISID_SVM_GATE_LP_NOT_UNIFORM);
    SVM_LP_CASE(lp5->address_leaf.ecx ^= 1u, unsupported,
                LAPISID_SVM_GATE_LP_NOT_UNIFORM);
    SVM_LP_CASE(lp5->memory_encryption_leaf.ecx ^= 1u, unsupported,
                LAPISID_SVM_GATE_LP_NOT_UNIFORM);
    SVM_LP_CASE(lp5->ext_leaf1.edx ^= 1u, unsupported,
                LAPISID_SVM_GATE_LP_NOT_UNIFORM);
    SVM_LP_CASE(lp5->ext_leaf0.eax = UINT32_C(0x80000022), unsupported,
                LAPISID_SVM_GATE_LP_NOT_UNIFORM);
    /* Registers no LP-local check reads are compared too: Fn8000_0001 EBX
     * and ECX outside SVM, Fn8000_0008 EBX and EDX, and Fn8000_001F EAX and
     * EDX while memory encryption is off. */
    SVM_LP_CASE(lp5->ext_leaf1.ebx ^= 1u, unsupported,
                LAPISID_SVM_GATE_LP_NOT_UNIFORM);
    SVM_LP_CASE(lp5->ext_leaf1.ecx ^= 1u, unsupported,
                LAPISID_SVM_GATE_LP_NOT_UNIFORM);
    SVM_LP_CASE(lp5->address_leaf.ebx ^= UINT32_C(1) << 24, unsupported,
                LAPISID_SVM_GATE_LP_NOT_UNIFORM);
    SVM_LP_CASE(lp5->address_leaf.edx ^= 1u, unsupported,
                LAPISID_SVM_GATE_LP_NOT_UNIFORM);
    SVM_LP_CASE(lp5->memory_encryption_leaf.eax ^= UINT32_C(1) << 1, unsupported,
                LAPISID_SVM_GATE_LP_NOT_UNIFORM);
    SVM_LP_CASE(lp5->memory_encryption_leaf.eax &= ~UINT32_C(1), unsupported,
                LAPISID_SVM_GATE_LP_NOT_UNIFORM);
    SVM_LP_CASE(lp5->memory_encryption_leaf.edx ^= 1u, unsupported,
                LAPISID_SVM_GATE_LP_NOT_UNIFORM);
    /* Ordering: the lowest failing LP wins; LP 0 is the uniformity anchor. */
    svm_test_captures(8);
    svm_captures[3].svm_leaf.edx &= ~LAPISID_SVM_EDX_NP;
    svm_captures[1].microcode_revision++;
    REQUIRE(svm_gate_fails(8, LAPISID_STATUS_UNSUPPORTED,
            LAPISID_SVM_GATE_MODEL_MISMATCH, 1) == 0);
    svm_test_captures(8);
    svm_captures[0].svm_leaf.edx &= ~LAPISID_SVM_EDX_NRIPS;
    REQUIRE(svm_gate_fails(8, LAPISID_STATUS_UNSUPPORTED,
            LAPISID_SVM_GATE_NRIP_SAVE_MISSING, 0) == 0);
    svm_test_captures(8);
    svm_captures[0].svm_leaf.edx ^= LAPISID_SVM_EDX_DECODE_ASSISTS;
    REQUIRE(svm_gate_fails(8, LAPISID_STATUS_UNSUPPORTED,
            LAPISID_SVM_GATE_LP_NOT_UNIFORM, 1) == 0);
    return 0;
}

/* Every architectural constant the SVM gate uses, pinned to its manual
 * value. Some cases build inputs with these macros, so a wrong macro would
 * otherwise move the input and the check together. */
static int test_svm_capability_constants(void)
{
    /* CPUID leaves, APM Vol. 3 Appendix E. */
    REQUIRE(LAPISID_CPUID_TOPOLOGY_LEAF == UINT32_C(0x0000000b) &&
            LAPISID_CPUID_EXT_MAX_LEAF == UINT32_C(0x80000000) &&
            LAPISID_CPUID_EXT_FEATURE_LEAF == UINT32_C(0x80000001) &&
            LAPISID_CPUID_EXT_ADDRESS_LEAF == UINT32_C(0x80000008) &&
            LAPISID_CPUID_SVM_LEAF == UINT32_C(0x8000000a) &&
            LAPISID_CPUID_MEMORY_ENCRYPTION_LEAF == UINT32_C(0x8000001f) &&
            LAPISID_CPUID_EXT_LEAF_LAST == UINT32_C(0x8000ffff));
    /* Fn0000_0001 fields that may differ per LP (E.3.2). */
    REQUIRE(LAPISID_CPUID_LEAF1_EBX_APIC_ID == UINT32_C(0xff000000) &&
            LAPISID_CPUID_LEAF1_ECX_OSXSAVE == UINT32_C(0x08000000) &&
            LAPISID_CPUID_LEAF1_ECX_HYPERVISOR == UINT32_C(0x80000000) &&
            LAPISID_CPUID_LEAF1_EDX_APIC == UINT32_C(0x00000200));
    /* Fn0000_0001_EDX[HTT], read with Table E-5. */
    REQUIRE(LAPISID_CPUID_LEAF1_EDX_HTT == UINT32_C(0x10000000));
    /* Fn8000_0001_ECX[SVM] (E.4.2) and Fn8000_000A (E.4.9). */
    REQUIRE(LAPISID_CPUID_EXT1_ECX_SVM == UINT32_C(0x00000004));
    REQUIRE(LAPISID_SVM_EDX_NP == UINT32_C(0x00000001) &&
            LAPISID_SVM_EDX_SVML == UINT32_C(0x00000004) &&
            LAPISID_SVM_EDX_NRIPS == UINT32_C(0x00000008) &&
            LAPISID_SVM_EDX_VMCB_CLEAN == UINT32_C(0x00000020) &&
            LAPISID_SVM_EDX_FLUSH_BY_ASID == UINT32_C(0x00000040) &&
            LAPISID_SVM_EDX_DECODE_ASSISTS == UINT32_C(0x00000080) &&
            LAPISID_SVM_EDX_ROGPT == UINT32_C(0x00200000) &&
            LAPISID_SVM_ECX_PAGING_WRITE == UINT32_C(0x00000002));
    /* Fn8000_001F_EAX[SME] (E.4.17); reductions 00h..05h as listed by PPR
     * 56569 (Model 51h), not checked for Model 21h. */
    REQUIRE(LAPISID_SME_EAX_SME == UINT32_C(0x00000001) &&
            LAPISID_SME_REDUCTION_MAX == 5u);
    /* EFER (Vol. 2 section 3.1.7), VM_CR (Figure 15-27) and SYSCFG
     * (Figure 3-11). */
    REQUIRE(LAPISID_MSR_EFER == UINT32_C(0xc0000080) &&
            LAPISID_EFER_SVME == UINT64_C(0x1000));
    REQUIRE(LAPISID_MSR_VM_CR == UINT32_C(0xc0010114) &&
            LAPISID_VM_CR_SKINIT_MASK == UINT64_C(0x7) &&
            LAPISID_VM_CR_LOCK == UINT64_C(0x8) &&
            LAPISID_VM_CR_SVMDIS == UINT64_C(0x10) &&
            LAPISID_VM_CR_RESERVED_MASK == UINT64_C(0xffffffffffffffe0));
    REQUIRE(LAPISID_MSR_SYSCFG == UINT32_C(0xc0010010) &&
            LAPISID_SYSCFG_DEFINED_MASK == UINT64_C(0x07fc0000) &&
            LAPISID_SYSCFG_MTRR_FIX_DRAM_MOD_EN == UINT64_C(0x00080000) &&
            LAPISID_SYSCFG_MEM_ENCRYPTION_MODE_EN == UINT64_C(0x00800000) &&
            LAPISID_SYSCFG_SECURE_NESTED_PAGING_EN == UINT64_C(0x01000000) &&
            LAPISID_SYSCFG_VMPL_EN == UINT64_C(0x02000000) &&
            LAPISID_SYSCFG_HOST_MULTI_KEY_EN == UINT64_C(0x04000000));
    /* Table 15-9 encodings and the long-mode physical address limit. */
    REQUIRE(LAPISID_SVM_TLB_CONTROL_FLUSH_ALL == 0x01u &&
            LAPISID_SVM_TLB_CONTROL_FLUSH_GUEST == 0x03u &&
            LAPISID_PHYSICAL_ADDRESS_BITS_MAX == 52u);
    return 0;
}

static uint32_t svm_vendor_word(const uint8_t *bytes)
{
    return (uint32_t)bytes[0] | ((uint32_t)bytes[1] << 8) |
        ((uint32_t)bytes[2] << 16) | ((uint32_t)bytes[3] << 24);
}

static void svm_profile_vendor(const char *vendor)
{
    memcpy(svm_profile.model.vendor_id, vendor, 12);
    svm_profile.leaf0.ebx = svm_vendor_word(&svm_profile.model.vendor_id[0]);
    svm_profile.leaf0.edx = svm_vendor_word(&svm_profile.model.vendor_id[4]);
    svm_profile.leaf0.ecx = svm_vendor_word(&svm_profile.model.vendor_id[8]);
}

/* Cases from the review of these tests: failures on the last LP, two
 * failures on one LP, Fn0000_0000 bound to the profile, each vendor word,
 * the registers the capability is derived from, overlap from below and
 * every byte of the vendor string. */
static int test_svm_capability_gate_review(void)
{
    static lapisid_svm_lp_capture captures_before[16];
    const lapisid_status unsupported = LAPISID_STATUS_UNSUPPORTED;
    const lapisid_status audit = LAPISID_STATUS_AUDIT_REQUIRED;
    lapisid_svm_lp_capture *lp5 = &svm_captures[5];
    lapisid_cpuid_reference_profile profile_before;
    lapisid_svm_capability capability;
    struct {
        lapisid_svm_gate_report report;
        lapisid_svm_capability capability;
    } below;
    unsigned char below_before[sizeof(below)];
    uint32_t i;
    svm_test_profile();

    /* Failures on the last LP and past LP 7 are found. */
    svm_test_captures(8);
    svm_captures[7].svm_leaf.edx &= ~LAPISID_SVM_EDX_NP;
    REQUIRE(svm_gate_fails(8, unsupported, LAPISID_SVM_GATE_NESTED_PAGING_MISSING, 7) == 0);
    svm_test_captures(8);
    svm_captures[7].svm_leaf.edx ^= LAPISID_SVM_EDX_DECODE_ASSISTS;
    REQUIRE(svm_gate_fails(8, unsupported, LAPISID_SVM_GATE_LP_NOT_UNIFORM, 7) == 0);
    svm_test_captures(16);
    svm_captures[15].microcode_revision++;
    REQUIRE(svm_gate_fails(16, unsupported, LAPISID_SVM_GATE_MODEL_MISMATCH, 15) == 0);
    svm_test_captures(1);
    svm_captures[0].efer |= LAPISID_EFER_SVME;
    REQUIRE(svm_gate_fails(1, audit, LAPISID_SVM_GATE_ALREADY_ENABLED, 0) == 0);
    svm_test_captures(LAPISID_LP_MAX_COUNT);
    svm_captures[LAPISID_LP_MAX_COUNT - 1u].svm_leaf.ebx = 1;
    REQUIRE(svm_gate_fails(LAPISID_LP_MAX_COUNT, unsupported,
            LAPISID_SVM_GATE_ASID_UNAVAILABLE, LAPISID_LP_MAX_COUNT - 1u) == 0);

    /* Fn0000_0000 of each LP is bound to the profile, not only to that LP's
     * own Fn8000_0000. */
    SVM_LP_CASE(lp5->leaf0.eax++, unsupported, LAPISID_SVM_GATE_MODEL_MISMATCH);
    SVM_LP_CASE((lp5->leaf0.ebx ^= 1u, lp5->ext_leaf0.ebx ^= 1u), unsupported,
                LAPISID_SVM_GATE_MODEL_MISMATCH);

    /* Fn8000_0000 repeats all three vendor words. */
    SVM_LP_CASE(lp5->ext_leaf0.ebx ^= 1u, unsupported, LAPISID_SVM_GATE_MODEL_MISMATCH);
    SVM_LP_CASE(lp5->ext_leaf0.edx ^= 1u, unsupported, LAPISID_SVM_GATE_MODEL_MISMATCH);

    /* Two failures on one LP: the earlier check wins. */
    SVM_LP_CASE((lp5->leaf1.ecx |= UINT32_C(0x80000000),
                 lp5->ext_leaf1.ecx &= ~LAPISID_CPUID_EXT1_ECX_SVM),
                audit, LAPISID_SVM_GATE_HYPERVISOR_PRESENT);
    SVM_LP_CASE((lp5->microcode_revision++, lp5->ext_leaf0.eax = UINT32_C(0x80000009)),
                unsupported, LAPISID_SVM_GATE_MODEL_MISMATCH);
    /* Section 15.4 tests the SVM bit before the leaf range of Fn8000_000A. */
    SVM_LP_CASE((lp5->ext_leaf0.eax = UINT32_C(0x80000009),
                 lp5->ext_leaf1.ecx &= ~LAPISID_CPUID_EXT1_ECX_SVM),
                unsupported, LAPISID_SVM_GATE_SVM_NOT_AVAILABLE);
    SVM_LP_CASE((lp5->ext_leaf1.ecx &= ~LAPISID_CPUID_EXT1_ECX_SVM,
                 lp5->vm_cr |= UINT64_C(1) << 5),
                unsupported, LAPISID_SVM_GATE_SVM_NOT_AVAILABLE);
    SVM_LP_CASE(lp5->vm_cr |= (UINT64_C(1) << 5) | LAPISID_VM_CR_SVMDIS,
                audit, LAPISID_SVM_GATE_VM_CR_RESERVED);
    /* SVMDIS with SVME set is no state firmware leaves (setting SVMDIS
     * while SVME is 1 is #GP, section 15.30.1), so another SVM owner is
     * reported, whatever SVML says; the SKINIT bits still come first. */
    SVM_LP_CASE((lp5->vm_cr |= LAPISID_VM_CR_SVMDIS, lp5->efer |= LAPISID_EFER_SVME),
                audit, LAPISID_SVM_GATE_ALREADY_ENABLED);
    SVM_LP_CASE((lp5->vm_cr |= LAPISID_VM_CR_SVMDIS,
                 lp5->svm_leaf.edx &= ~LAPISID_SVM_EDX_SVML,
                 lp5->efer |= LAPISID_EFER_SVME),
                audit, LAPISID_SVM_GATE_ALREADY_ENABLED);
    SVM_LP_CASE((lp5->vm_cr |= UINT64_C(1), lp5->efer |= LAPISID_EFER_SVME),
                audit, LAPISID_SVM_GATE_VM_CR_SKINIT_STATE);
    SVM_LP_CASE((lp5->efer |= LAPISID_EFER_SVME,
                 lp5->syscfg |= LAPISID_SYSCFG_SECURE_NESTED_PAGING_EN),
                audit, LAPISID_SVM_GATE_ALREADY_ENABLED);
    SVM_LP_CASE((lp5->syscfg |= LAPISID_SYSCFG_SECURE_NESTED_PAGING_EN |
                     LAPISID_SYSCFG_MEM_ENCRYPTION_MODE_EN,
                 lp5->memory_encryption_leaf.eax &= ~LAPISID_SME_EAX_SME),
                audit, LAPISID_SVM_GATE_SECURE_NESTED_PAGING);
    SVM_LP_CASE((lp5->syscfg |= LAPISID_SYSCFG_MEM_ENCRYPTION_MODE_EN,
                 lp5->memory_encryption_leaf.eax &= ~LAPISID_SME_EAX_SME,
                 lp5->svm_leaf.edx &= ~LAPISID_SVM_EDX_NP),
                audit, LAPISID_SVM_GATE_MEMORY_ENCRYPTION_INCONSISTENT);
    SVM_LP_CASE(lp5->svm_leaf.edx &= ~(LAPISID_SVM_EDX_NP | LAPISID_SVM_EDX_NRIPS),
                unsupported, LAPISID_SVM_GATE_NESTED_PAGING_MISSING);
    SVM_LP_CASE((lp5->svm_leaf.edx &= ~LAPISID_SVM_EDX_NRIPS, lp5->svm_leaf.ebx = 1),
                unsupported, LAPISID_SVM_GATE_NRIP_SAVE_MISSING);
    SVM_LP_CASE((lp5->svm_leaf.ebx = 1, lp5->address_leaf.eax = UINT32_C(0x00003000)),
                unsupported, LAPISID_SVM_GATE_ASID_UNAVAILABLE);

    /* A lower non-uniform LP wins over a higher LP-local failure: one
     * ascending pass. */
    svm_test_captures(8);
    svm_captures[2].svm_leaf.edx ^= LAPISID_SVM_EDX_DECODE_ASSISTS;
    svm_captures[6].leaf1.ecx |= UINT32_C(0x80000000);
    REQUIRE(svm_gate_fails(8, unsupported, LAPISID_SVM_GATE_LP_NOT_UNIFORM, 2) == 0);

    /* Uniformity covers the registers the capability is derived from. */
    SVM_LP_CASE(lp5->address_leaf.eax = UINT32_C(0x00003028), unsupported,
                LAPISID_SVM_GATE_LP_NOT_UNIFORM);
    SVM_LP_CASE(lp5->svm_leaf.eax = 2, unsupported, LAPISID_SVM_GATE_LP_NOT_UNIFORM);
    SVM_LP_CASE(lp5->svm_leaf.ecx ^= LAPISID_SVM_ECX_PAGING_WRITE, unsupported,
                LAPISID_SVM_GATE_LP_NOT_UNIFORM);
    SVM_LP_CASE(lp5->memory_encryption_leaf.ebx ^= 1u, unsupported,
                LAPISID_SVM_GATE_LP_NOT_UNIFORM);

    /* SvmRev is EAX[7:0] (31:8 reserved) and ECX is copied. */
    svm_test_captures(16);
    for (i = 0; i < 16; ++i) {
        svm_captures[i].svm_leaf.eax = UINT32_C(0xabcdefa5);
        svm_captures[i].svm_leaf.ecx = LAPISID_SVM_ECX_PAGING_WRITE;
    }
    REQUIRE(svm_gate_passes(16, &capability) == 0);
    REQUIRE(capability.svm_revision == 0xa5 &&
            capability.svm_feature_ecx == LAPISID_SVM_ECX_PAGING_WRITE);

    /* GuestPhysAddrSize 52 is valid and Fn8000_0008_EAX[31:24] is
     * reserved. */
    svm_test_captures(16);
    for (i = 0; i < 16; ++i)
        svm_captures[i].address_leaf.eax = UINT32_C(0x00343030);
    REQUIRE(svm_gate_passes(16, &capability) == 0);
    REQUIRE(capability.guest_physical_address_bits == 52);
    svm_test_captures(16);
    for (i = 0; i < 16; ++i)
        svm_captures[i].address_leaf.eax = UINT32_C(0xff003030);
    REQUIRE(svm_gate_passes(16, &capability) == 0);
    REQUIRE(capability.physical_address_bits == 48 &&
            capability.guest_physical_address_bits == 48);

    /* The largest accepted extended leaf, and Fn8000_001F as the last leaf
     * while memory encryption is on. */
    svm_test_captures(16);
    for (i = 0; i < 16; ++i)
        svm_captures[i].ext_leaf0.eax = UINT32_C(0x8000ffff);
    REQUIRE(svm_gate_passes(16, &capability) == 0);
    svm_test_captures(16);
    for (i = 0; i < 16; ++i) {
        svm_captures[i].ext_leaf0.eax = UINT32_C(0x8000001f);
        svm_captures[i].syscfg = UINT64_C(0x00800000);
    }
    REQUIRE(svm_gate_passes(16, &capability) == 0);

    /* A report just below the capability is accepted; one overlapping it is
     * refused without a write. A report on the last capture is refused,
     * and an overlapping report wins over another invalid argument. */
    svm_test_captures(16);
    REQUIRE(lapisid_svm_capability_evaluate(&svm_profile, svm_captures, 16,
            &below.capability, &below.report) == LAPISID_STATUS_OK &&
            below.report.reason == LAPISID_SVM_GATE_OK);
    memset(&below, 0x5a, sizeof(below));
    memcpy(below_before, &below, sizeof(below));
    REQUIRE(lapisid_svm_capability_evaluate(&svm_profile, svm_captures, 16,
            &below.capability,
            (lapisid_svm_gate_report *)(void *)((unsigned char *)&below + 4)) ==
            LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(memcmp(below_before, &below, sizeof(below)) == 0);
    memcpy(captures_before, svm_captures, sizeof(captures_before));
    REQUIRE(lapisid_svm_capability_evaluate(&svm_profile, svm_captures, 16,
            &capability, (lapisid_svm_gate_report *)(void *)&svm_captures[15]) ==
            LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(memcmp(captures_before, svm_captures, sizeof(captures_before)) == 0);
    memcpy(&profile_before, &svm_profile, sizeof(profile_before));
    REQUIRE(lapisid_svm_capability_evaluate(&svm_profile, svm_captures, 16,
            (lapisid_svm_capability *)0,
            (lapisid_svm_gate_report *)(void *)&svm_profile.interface_responses[7]) ==
            LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(memcmp(&profile_before, &svm_profile, sizeof(profile_before)) == 0);

    /* Every byte of "AuthenticAMD" is compared, and the backend check comes
     * before the vendor check. */
    for (i = 0; i < 12; ++i) {
        char vendor[13];
        memcpy(vendor, "AuthenticAMD", 13);
        vendor[i] = (char)(vendor[i] ^ 0x20);
        svm_test_profile();
        svm_profile_vendor(vendor);
        REQUIRE(lapisid_reference_profile_validate(&svm_profile) == LAPISID_STATUS_OK);
        REQUIRE(svm_gate_fails(16, unsupported, LAPISID_SVM_GATE_VENDOR_NOT_AMD,
                LAPISID_LP_INDEX_UNKNOWN) == 0);
    }
    svm_test_profile();
    svm_profile_vendor("GenuineIntel");
    svm_profile.model.backend = LAPISID_BACKEND_VMX;
    REQUIRE(svm_gate_fails(16, unsupported, LAPISID_SVM_GATE_PROFILE_NOT_SVM,
            LAPISID_LP_INDEX_UNKNOWN) == 0);
    svm_test_profile();

    /* Every VM_CR bit 63:5 is reserved. */
    for (i = 5; i < 64; ++i)
        SVM_LP_CASE(lp5->vm_cr |= UINT64_C(1) << i, audit,
                    LAPISID_SVM_GATE_VM_CR_RESERVED);
    return 0;
}

static void svm_all_vm_cr(uint32_t count, uint64_t vm_cr)
{
    uint32_t i;
    for (i = 0; i < count; ++i)
        svm_captures[i].vm_cr = vm_cr;
}

static void svm_all_syscfg(uint32_t count, uint64_t syscfg)
{
    uint32_t i;
    for (i = 0; i < count; ++i)
        svm_captures[i].syscfg = syscfg;
}

static void svm_all_svm_edx(uint32_t count, uint32_t edx)
{
    uint32_t i;
    for (i = 0; i < count; ++i)
        svm_captures[i].svm_leaf.edx = edx;
}

/* Memory encryption on (SYSCFG bit 23) with the given PhysAddrReduction and
 * C-bit on the first count captures. */
static void svm_test_encryption(uint32_t count, uint32_t reduction,
                                uint32_t c_bit)
{
    uint32_t i;
    for (i = 0; i < count; ++i) {
        svm_captures[i].syscfg = UINT64_C(0x00800000);
        svm_captures[i].memory_encryption_leaf.ebx = (reduction << 6) | c_bit;
    }
}

/* Sixteen LPs with the lab model's CPUID values (Family 19h Model 21h),
 * all literals. VM_CR, EFER and SYSCFG were not measured on the lab machine:
 * VM_CR 08h is the enable recipe (SvmeDisable 0, Lock 1) of PPR 56569,
 * which covers Model 51h, not Model 21h, and SYSCFG 740000h has the MTRR
 * and TOM2 bits 18, 20, 21 and 22 set. */
static void svm_test_lab_model(void)
{
    uint32_t i;
    svm_test_captures(16);
    for (i = 0; i < 16; ++i) {
        lapisid_svm_lp_capture *capture = &svm_captures[i];
        capture->ext_leaf1.ebx = UINT32_C(0x20000000);
        capture->ext_leaf1.ecx = UINT32_C(0x75c237ff);
        capture->ext_leaf1.edx = UINT32_C(0x2fd3fbff);
        capture->address_leaf.eax = UINT32_C(0x00003030);
        capture->address_leaf.ebx = UINT32_C(0x111ef657);
        capture->address_leaf.ecx = UINT32_C(0x0000400f);
        capture->address_leaf.edx = UINT32_C(0x00010000);
        capture->svm_leaf.eax = UINT32_C(0x00000001);
        capture->svm_leaf.ebx = UINT32_C(0x00008000);
        capture->svm_leaf.ecx = 0;
        capture->svm_leaf.edx = UINT32_C(0x101bbcff);
        capture->memory_encryption_leaf.eax = UINT32_C(0x0001780f);
        capture->memory_encryption_leaf.ebx = UINT32_C(0x00000173);
        capture->memory_encryption_leaf.ecx = UINT32_C(0x000001fd);
        capture->memory_encryption_leaf.edx = UINT32_C(0x00000001);
        capture->vm_cr = UINT64_C(0x8);
        capture->efer = UINT64_C(0xd01);
        capture->syscfg = UINT64_C(0x00740000);
    }
}

/* Known answers with the lab model's register values, written as literals
 * so that no svm_capability.h macro takes part in the input. */
static int test_svm_capability_gate_lab_model(void)
{
    const lapisid_status unsupported = LAPISID_STATUS_UNSUPPORTED;
    const lapisid_status audit = LAPISID_STATUS_AUDIT_REQUIRED;
    lapisid_svm_capability capability;
    svm_test_profile();
    svm_test_lab_model();
    REQUIRE(svm_gate_passes(16, &capability) == 0);
    REQUIRE(capability.logical_processor_count == 16 &&
            capability.svm_revision == 1 && capability.asid_count == 0x8000u &&
            capability.svm_feature_ecx == 0 &&
            capability.svm_feature_edx == UINT32_C(0x101bbcff) &&
            capability.physical_address_bits == 48 &&
            capability.effective_physical_address_bits == 48 &&
            capability.guest_physical_address_bits == 48 &&
            capability.memory_encryption_enabled == 0 &&
            capability.c_bit_position == 0 &&
            capability.npt_change_tlb_control == 0x03);
    /* SME enabled by firmware (SYSCFG bit 23): 48 bits become 43, C-bit 51. */
    svm_all_syscfg(16, UINT64_C(0x00f40000));
    REQUIRE(svm_gate_passes(16, &capability) == 0);
    REQUIRE(capability.physical_address_bits == 48 &&
            capability.effective_physical_address_bits == 43 &&
            capability.memory_encryption_enabled == 1 &&
            capability.c_bit_position == 51);
    /* FlushByAsid (EDX bit 6) clear: 01h is the only flush. */
    svm_test_lab_model();
    svm_all_svm_edx(16, UINT32_C(0x101bbcbf));
    REQUIRE(svm_gate_passes(16, &capability) == 0);
    REQUIRE(capability.npt_change_tlb_control == 0x01);
    /* PPR 56569 (Model 51h, not checked for Model 21h), "Disable AMD
     * Virtualization": SvmLockKey 0, SvmeDisable 1, Lock 1, so VM_CR 18h.
     * The lab part reports SVML (Fn8000_000A_EDX 101BBCFFh, bit 2), so the
     * reason is DISABLED_WITH_KEY, as for 10h; with SVML clear it is
     * DISABLED_BY_FIRMWARE. */
    svm_test_lab_model();
    svm_all_vm_cr(16, UINT64_C(0x18));
    REQUIRE(svm_gate_fails(16, unsupported, LAPISID_SVM_GATE_DISABLED_WITH_KEY, 0) == 0);
    svm_all_vm_cr(16, UINT64_C(0x10));
    REQUIRE(svm_gate_fails(16, unsupported, LAPISID_SVM_GATE_DISABLED_WITH_KEY, 0) == 0);
    svm_all_vm_cr(16, UINT64_C(0x18));
    svm_all_svm_edx(16, UINT32_C(0x101bbcfb));
    REQUIRE(svm_gate_fails(16, unsupported, LAPISID_SVM_GATE_DISABLED_BY_FIRMWARE, 0) == 0);
    /* VM_CR after SKINIT, or with INIT redirected (R_INIT and LOCK, 0Ah). */
    svm_test_lab_model();
    svm_all_vm_cr(16, UINT64_C(0x0a));
    REQUIRE(svm_gate_fails(16, audit, LAPISID_SVM_GATE_VM_CR_SKINIT_STATE, 0) == 0);
    svm_all_vm_cr(16, UINT64_C(0x0f));
    REQUIRE(svm_gate_fails(16, audit, LAPISID_SVM_GATE_VM_CR_SKINIT_STATE, 0) == 0);
    svm_all_vm_cr(16, UINT64_C(0x28));
    REQUIRE(svm_gate_fails(16, audit, LAPISID_SVM_GATE_VM_CR_RESERVED, 0) == 0);
    svm_all_vm_cr(16, 0);
    REQUIRE(svm_gate_passes(16, &capability) == 0);
    /* EFER.SVME is bit 12 (EFER 1D01h); bit 13 is not SVME. */
    svm_test_lab_model();
    svm_captures[0].efer = UINT64_C(0x1d01);
    REQUIRE(svm_gate_fails(16, audit, LAPISID_SVM_GATE_ALREADY_ENABLED, 0) == 0);
    svm_captures[0].efer = UINT64_C(0x2d01);
    REQUIRE(svm_gate_passes(16, &capability) == 0);
    /* One cleared bit of the model's values: SVM (Fn8000_0001_ECX bit 2),
     * NP (Fn8000_000A_EDX bit 0), NRIPS (bit 3), SME (Fn8000_001F_EAX bit
     * 0) while SYSCFG bit 23 is set. */
    svm_test_lab_model();
    svm_captures[0].ext_leaf1.ecx = UINT32_C(0x75c237fb);
    REQUIRE(svm_gate_fails(16, unsupported, LAPISID_SVM_GATE_SVM_NOT_AVAILABLE, 0) == 0);
    svm_test_lab_model();
    svm_captures[0].svm_leaf.edx = UINT32_C(0x101bbcfe);
    REQUIRE(svm_gate_fails(16, unsupported, LAPISID_SVM_GATE_NESTED_PAGING_MISSING, 0) == 0);
    svm_captures[0].svm_leaf.edx = UINT32_C(0x101bbcf7);
    REQUIRE(svm_gate_fails(16, unsupported, LAPISID_SVM_GATE_NRIP_SAVE_MISSING, 0) == 0);
    svm_test_lab_model();
    svm_all_syscfg(16, UINT64_C(0x00f40000));
    svm_captures[0].memory_encryption_leaf.eax = UINT32_C(0x0001780e);
    REQUIRE(svm_gate_fails(16, audit,
            LAPISID_SVM_GATE_MEMORY_ENCRYPTION_INCONSISTENT, 0) == 0);
    /* SYSCFG bits 24, 25 and 26 (SNP, VMPL, multi-key), and MBZ bit 27. */
    svm_test_lab_model();
    svm_all_syscfg(16, UINT64_C(0x01740000));
    REQUIRE(svm_gate_fails(16, audit, LAPISID_SVM_GATE_SECURE_NESTED_PAGING, 0) == 0);
    svm_all_syscfg(16, UINT64_C(0x02740000));
    REQUIRE(svm_gate_fails(16, audit, LAPISID_SVM_GATE_SECURE_NESTED_PAGING, 0) == 0);
    svm_all_syscfg(16, UINT64_C(0x04740000));
    REQUIRE(svm_gate_fails(16, audit, LAPISID_SVM_GATE_SECURE_NESTED_PAGING, 0) == 0);
    svm_all_syscfg(16, UINT64_C(0x08740000));
    REQUIRE(svm_gate_fails(16, audit, LAPISID_SVM_GATE_SYSCFG_RESERVED, 0) == 0);
    /* The extended leaf limit is 8000_FFFFh. */
    svm_test_lab_model();
    svm_captures[0].ext_leaf0.eax = UINT32_C(0x80010000);
    REQUIRE(svm_gate_fails(16, unsupported, LAPISID_SVM_GATE_LEAF_RANGE, 0) == 0);
    return 0;
}

/* Rules added after the review of the gate: VM_CR SKINIT bits, SYSCFG MBZ
 * bits, leaf 1 and Fn8000_0001_EAX bound to the profile, leaf ranges in
 * section 15.4 order, C-bit and reduction limits, SYSCFG bit 19 and EFER per
 * LP, the LP set, and reports placed in or next to the capture array. */
static int test_svm_capability_gate_rules(void)
{
    static struct {
        lapisid_svm_lp_capture captures[LAPISID_LP_MAX_COUNT + 1u];
        lapisid_svm_gate_report report;
    } oversized;
    static struct {
        lapisid_svm_gate_report report;
        lapisid_svm_lp_capture captures[16];
    } after_report;
    static const uint32_t bad_encryption[][2] = {
        {5u, 42u}, {5u, 40u}, {5u, 0u}, {5u, 52u}, {5u, 63u},
        {0u, 47u}, {6u, 51u}, {47u, 51u}, {63u, 51u}
    };
    unsigned char after_before[sizeof(after_report)];
    const lapisid_status unsupported = LAPISID_STATUS_UNSUPPORTED;
    const lapisid_status audit = LAPISID_STATUS_AUDIT_REQUIRED;
    lapisid_svm_lp_capture *lp5 = &svm_captures[5];
    lapisid_svm_lp_capture entry_before;
    lapisid_svm_capability capability;
    uint32_t i;
    svm_test_profile();

    /* VM_CR DPD, R_INIT and DIS_A20M: SKINIT sets all three (section 15.27)
     * and a VMM sets R_INIT to redirect INIT, so another SVM owner was
     * here. */
    for (i = 0; i < 3u; ++i)
        SVM_LP_CASE(lp5->vm_cr |= UINT64_C(1) << i, audit,
                    LAPISID_SVM_GATE_VM_CR_SKINIT_STATE);
    /* SYSCFG bits 63:27 and 17:0 are MBZ (Figure 3-11). */
    for (i = 0; i < 64u; ++i) {
        if (i >= 18u && i <= 26u)
            continue;
        SVM_LP_CASE(lp5->syscfg |= UINT64_C(1) << i, audit,
                    LAPISID_SVM_GATE_SYSCFG_RESERVED);
    }

    /* Fn0000_0001 outside APIC ID, OSXSAVE, bit 31 and APIC, and
     * Fn8000_0001_EAX, are bound to the profile. */
    for (i = 0; i < 32u; ++i) {
        const uint32_t bit = UINT32_C(1) << i;
        if (i < 24u)
            SVM_LP_CASE(lp5->leaf1.ebx ^= bit, unsupported,
                        LAPISID_SVM_GATE_MODEL_MISMATCH);
        if (i != 27u && i != 31u)
            SVM_LP_CASE(lp5->leaf1.ecx ^= bit, unsupported,
                        LAPISID_SVM_GATE_MODEL_MISMATCH);
        if (i != 9u)
            SVM_LP_CASE(lp5->leaf1.edx ^= bit, unsupported,
                        LAPISID_SVM_GATE_MODEL_MISMATCH);
        SVM_LP_CASE(lp5->ext_leaf1.eax ^= bit, unsupported,
                    LAPISID_SVM_GATE_MODEL_MISMATCH);
    }
    /* Also when every LP agrees on a value the profile does not have. */
    svm_test_captures(8);
    for (i = 0; i < 8u; ++i)
        svm_captures[i].leaf1.ecx &= ~UINT32_C(0x00100000); /* SSE4.2 */
    REQUIRE(svm_gate_fails(8, unsupported, LAPISID_SVM_GATE_MODEL_MISMATCH, 0) == 0);
    svm_test_captures(8);
    for (i = 0; i < 8u; ++i)
        svm_captures[i].ext_leaf1.eax = UINT32_C(0x00870f10);
    REQUIRE(svm_gate_fails(8, unsupported, LAPISID_SVM_GATE_MODEL_MISMATCH, 0) == 0);

    /* Fn0000_0000_EAX must reach Fn0000_000B, the source of the x2APIC ID. */
    svm_profile.leaf0.eax = UINT32_C(0x0a);
    svm_test_captures(8);
    REQUIRE(svm_gate_fails(8, unsupported, LAPISID_SVM_GATE_LEAF_RANGE, 0) == 0);
    svm_profile.leaf0.eax = UINT32_C(0x0b);
    svm_test_captures(8);
    REQUIRE(svm_gate_passes(8, &capability) == 0);
    svm_test_profile();
    /* Section 15.4 tests Fn8000_0001_ECX[SVM] before anything in
     * Fn8000_000A, so a part without SVM is SVM_NOT_AVAILABLE whatever its
     * LFuncExt, as long as Fn8000_0001 exists. */
    SVM_LP_CASE((lp5->ext_leaf0.eax = UINT32_C(0x80000001),
                 lp5->ext_leaf1.ecx = 0), unsupported,
                LAPISID_SVM_GATE_SVM_NOT_AVAILABLE);
    SVM_LP_CASE(lp5->ext_leaf0.eax = UINT32_C(0x80000001), unsupported,
                LAPISID_SVM_GATE_LEAF_RANGE);
    SVM_LP_CASE((lp5->ext_leaf0.eax = UINT32_C(0x80000000),
                 lp5->ext_leaf1.ecx = 0), unsupported,
                LAPISID_SVM_GATE_LEAF_RANGE);
    SVM_LP_CASE(lp5->ext_leaf0.eax = 0, unsupported, LAPISID_SVM_GATE_LEAF_RANGE);

    /* Within one LP: reserved VM_CR bits, then SKINIT bits, then EFER.SVME,
     * then SVMDIS; the SVM bit before any Fn8000_000A field; EFER before
     * SYSCFG; MBZ SYSCFG bits before SEV-SNP; memory encryption consistency
     * before the address widths. */
    SVM_LP_CASE(lp5->vm_cr = UINT64_C(0x38), audit, LAPISID_SVM_GATE_VM_CR_RESERVED);
    SVM_LP_CASE(lp5->vm_cr = UINT64_C(0x23), audit, LAPISID_SVM_GATE_VM_CR_RESERVED);
    SVM_LP_CASE(lp5->vm_cr = UINT64_C(0x1a), audit, LAPISID_SVM_GATE_VM_CR_SKINIT_STATE);
    SVM_LP_CASE((lp5->ext_leaf1.ecx = 0, lp5->vm_cr = UINT64_C(0x18),
                 lp5->svm_leaf.eax = 0, lp5->svm_leaf.ebx = 0,
                 lp5->svm_leaf.edx = 0), unsupported,
                LAPISID_SVM_GATE_SVM_NOT_AVAILABLE);
    SVM_LP_CASE((lp5->efer = UINT64_C(0x1d01), lp5->syscfg = UINT64_C(1)), audit,
                LAPISID_SVM_GATE_ALREADY_ENABLED);
    SVM_LP_CASE(lp5->syscfg = UINT64_C(0x01000001), audit,
                LAPISID_SVM_GATE_SYSCFG_RESERVED);
    SVM_LP_CASE((lp5->syscfg = UINT64_C(0x00800000),
                 lp5->memory_encryption_leaf.eax = 0,
                 lp5->memory_encryption_leaf.ebx = UINT32_C(63) << 6),
                audit, LAPISID_SVM_GATE_MEMORY_ENCRYPTION_INCONSISTENT);

    /* With memory encryption on, PhysAddrReduction is 0..5 (the range PPR
     * 56569 lists for Model 51h) and the C-bit sits at or above the
     * effective width and below bit 52. */
    svm_test_captures(8);
    svm_test_encryption(8, 5u, 43u);
    REQUIRE(svm_gate_passes(8, &capability) == 0);
    REQUIRE(capability.effective_physical_address_bits == 43 &&
            capability.c_bit_position == 43);
    svm_test_captures(8);
    svm_test_encryption(8, 0u, 48u);
    REQUIRE(svm_gate_passes(8, &capability) == 0);
    REQUIRE(capability.effective_physical_address_bits == 48 &&
            capability.c_bit_position == 48);
    for (i = 0; i < sizeof(bad_encryption) / sizeof(bad_encryption[0]); ++i) {
        svm_test_captures(8);
        svm_test_encryption(8, bad_encryption[i][0], bad_encryption[i][1]);
        REQUIRE(svm_gate_fails(8, audit,
                LAPISID_SVM_GATE_MEMORY_ENCRYPTION_INCONSISTENT, 0) == 0);
    }

    /* SYSCFG values firmware leaves set pass when uniform. Bit 19
     * (MtrrFixDramModEn) is per thread in PPR 56569 (Model 51h; not
     * verified for Model 21h) and alone may differ; it hides no other
     * difference. */
    svm_test_captures(8);
    svm_all_syscfg(8, UINT64_C(0x007c0000));
    REQUIRE(svm_gate_passes(8, &capability) == 0);
    svm_test_captures(8);
    svm_captures[0].syscfg = UINT64_C(0x00080000);
    REQUIRE(svm_gate_passes(8, &capability) == 0);
    svm_test_captures(8);
    lp5->syscfg = UINT64_C(0x00080000);
    REQUIRE(svm_gate_passes(8, &capability) == 0);
    SVM_LP_CASE(lp5->syscfg = UINT64_C(0x000c0000), unsupported,
                LAPISID_SVM_GATE_LP_NOT_UNIFORM);
    SVM_LP_CASE(lp5->syscfg = UINT64_C(0x00180000), unsupported,
                LAPISID_SVM_GATE_LP_NOT_UNIFORM);
    /* VM_CR must match in full: LOCK on LP 5 only, SVMDIS clear everywhere,
     * is still a difference. */
    svm_test_captures(8);
    svm_all_vm_cr(8, 0);
    lp5->vm_cr = UINT64_C(0x8);
    REQUIRE(svm_gate_fails(8, unsupported, LAPISID_SVM_GATE_LP_NOT_UNIFORM, 5) == 0);
    /* EFER may differ per LP while SVME is clear. */
    svm_test_captures(8);
    svm_captures[0].efer = UINT64_C(0x1);
    svm_captures[4].efer = UINT64_C(0x501);
    REQUIRE(svm_gate_passes(8, &capability) == 0);

    /* Every LP exactly once. Sixteen copies of LP 0's capture: */
    svm_test_captures(16);
    for (i = 1; i < 16u; ++i)
        svm_captures[i] = svm_captures[0];
    REQUIRE(svm_gate_fails(16, audit, LAPISID_SVM_GATE_LP_SET_INVALID, 1) == 0);
    /* Part of one 16-thread package (NC 15): */
    svm_test_captures(16);
    REQUIRE(svm_gate_fails(1, audit, LAPISID_SVM_GATE_LP_SET_INVALID,
            LAPISID_LP_INDEX_UNKNOWN) == 0);
    REQUIRE(svm_gate_fails(8, audit, LAPISID_SVM_GATE_LP_SET_INVALID,
            LAPISID_LP_INDEX_UNKNOWN) == 0);
    REQUIRE(svm_gate_fails(15, audit, LAPISID_SVM_GATE_LP_SET_INVALID,
            LAPISID_LP_INDEX_UNKNOWN) == 0);
    REQUIRE(svm_gate_passes(16, &capability) == 0);
    /* Two packages of 16 threads: 32 LPs pass, 24 do not, and an LP-local
     * failure is reported before the count. */
    svm_test_packages(32, 16, 4);
    REQUIRE(svm_gate_passes(32, &capability) == 0);
    REQUIRE(capability.logical_processor_count == 32);
    REQUIRE(svm_gate_fails(24, audit, LAPISID_SVM_GATE_LP_SET_INVALID,
            LAPISID_LP_INDEX_UNKNOWN) == 0);
    svm_captures[5].svm_leaf.edx &= ~UINT32_C(0x1);
    REQUIRE(svm_gate_fails(24, unsupported,
            LAPISID_SVM_GATE_NESTED_PAGING_MISSING, 5) == 0);
    /* The x2APIC ID's low byte is the initial APIC ID, and no ID repeats. */
    SVM_LP_CASE(lp5->x2apic_id = 6, audit, LAPISID_SVM_GATE_LP_SET_INVALID);
    SVM_LP_CASE(lp5->leaf1.ebx ^= UINT32_C(1) << 24, audit,
                LAPISID_SVM_GATE_LP_SET_INVALID);
    SVM_LP_CASE((lp5->leaf1.ebx = UINT32_C(0x04080800), lp5->x2apic_id = 4),
                audit, LAPISID_SVM_GATE_LP_SET_INVALID);
    /* Only the low byte must equal the initial APIC ID. With one LP per
     * package (NC 0, ApicIdSize 0) every ID is a package of its own, so
     * the high bits name no other package. */
    svm_test_packages(8, 1, 0);
    svm_captures[0].x2apic_id = UINT32_C(0x100);
    REQUIRE(svm_gate_passes(8, &capability) == 0);
    svm_captures[0].x2apic_id = 1;
    REQUIRE(svm_gate_fails(8, audit, LAPISID_SVM_GATE_LP_SET_INVALID, 0) == 0);
    /* On one LP the local checks come first, then uniformity, then the
     * identity; across LPs the lowest failing LP is reported. */
    SVM_LP_CASE((lp5->leaf1.ebx = UINT32_C(0x04080800), lp5->x2apic_id = 4,
                 lp5->svm_leaf.ebx = UINT32_C(0x4000)), unsupported,
                LAPISID_SVM_GATE_LP_NOT_UNIFORM);
    SVM_LP_CASE((lp5->leaf1.ebx = UINT32_C(0x04080800), lp5->x2apic_id = 4,
                 lp5->efer = UINT64_C(0x1d01)), audit,
                LAPISID_SVM_GATE_ALREADY_ENABLED);
    svm_test_captures(8);
    svm_captures[3].leaf1.ebx = UINT32_C(0x02080800);
    svm_captures[3].x2apic_id = 2;
    svm_captures[5].svm_leaf.edx &= ~UINT32_C(0x1);
    REQUIRE(svm_gate_fails(8, audit, LAPISID_SVM_GATE_LP_SET_INVALID, 3) == 0);
    /* x2APIC IDs above 255 are compared in full. */
    svm_test_captures(LAPISID_LP_MAX_COUNT);
    svm_captures[300].x2apic_id = UINT32_C(44);
    REQUIRE(svm_gate_fails(LAPISID_LP_MAX_COUNT, audit,
            LAPISID_SVM_GATE_LP_SET_INVALID, 300) == 0);
    svm_captures[300].x2apic_id = UINT32_C(0x1002c);
    /* With ApicIdSize 7 the moved LP leaves its package one short and
     * starts another. ApicIdSize 0 with NC 127 is refused, though 4096 is a
     * multiple of 128: LapisID treats every LP as a package of its own,
     * stricter than E.5.2's legacy NC+1. With one LP per package the moved
     * ID passes. */
    REQUIRE(svm_gate_fails(LAPISID_LP_MAX_COUNT, audit,
            LAPISID_SVM_GATE_LP_SET_INVALID, LAPISID_LP_INDEX_UNKNOWN) == 0);
    for (i = 0; i < LAPISID_LP_MAX_COUNT; ++i)
        svm_captures[i].address_leaf.ecx = UINT32_C(0x7f);
    REQUIRE(svm_gate_fails(LAPISID_LP_MAX_COUNT, audit,
            LAPISID_SVM_GATE_LP_SET_INVALID, LAPISID_LP_INDEX_UNKNOWN) == 0);
    svm_test_packages(LAPISID_LP_MAX_COUNT, 1, 0);
    svm_captures[300].x2apic_id = UINT32_C(0x1002c);
    REQUIRE(svm_gate_passes(LAPISID_LP_MAX_COUNT, &capability) == 0);

    /* A report inside the caller's capture array is refused even past
     * LAPISID_LP_MAX_COUNT entries, and nothing is written. Just past the
     * array the report is the caller's own memory and is written. */
    memset(&oversized, 0x5a, sizeof(oversized));
    memcpy(&entry_before, &oversized.captures[LAPISID_LP_MAX_COUNT],
           sizeof(entry_before));
    REQUIRE(lapisid_svm_capability_evaluate(&svm_profile, oversized.captures,
            LAPISID_LP_MAX_COUNT + 1u, &capability,
            (lapisid_svm_gate_report *)(void *)
                &oversized.captures[LAPISID_LP_MAX_COUNT]) ==
            LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(memcmp(&entry_before, &oversized.captures[LAPISID_LP_MAX_COUNT],
                   sizeof(entry_before)) == 0);
    REQUIRE(lapisid_svm_capability_evaluate(&svm_profile, oversized.captures,
            LAPISID_LP_MAX_COUNT + 1u, &capability, &oversized.report) ==
            LAPISID_STATUS_INVALID_ARGUMENT &&
            oversized.report.reason == LAPISID_SVM_GATE_INVALID_ARGUMENT &&
            oversized.report.logical_processor_index == LAPISID_LP_INDEX_UNKNOWN);
    /* A report that starts below the capture array and reaches into it is
     * refused; one that ends where the array starts is accepted. */
    svm_test_captures(16);
    memcpy(after_report.captures, svm_captures, sizeof(after_report.captures));
    memset(&after_report.report, 0x5a, sizeof(after_report.report));
    memcpy(after_before, &after_report, sizeof(after_report));
    REQUIRE(lapisid_svm_capability_evaluate(&svm_profile, after_report.captures,
            16, &capability,
            (lapisid_svm_gate_report *)(void *)
                ((unsigned char *)after_report.captures - 4)) ==
            LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(memcmp(after_before, &after_report, sizeof(after_report)) == 0);
    REQUIRE(lapisid_svm_capability_evaluate(&svm_profile, after_report.captures,
            16, &capability, &after_report.report) == LAPISID_STATUS_OK &&
            after_report.report.reason == LAPISID_SVM_GATE_OK);
    return 0;
}

/* Sets Fn0000_0001 EBX[23:0] and EDX in the profile and in captures
 * 0 .. count - 1, keeping each capture's initial APIC ID. */
static void svm_test_leaf1(uint32_t count, uint32_t ebx, uint32_t edx)
{
    uint32_t i;
    svm_profile.leaf1.ebx = ebx;
    svm_profile.leaf1.edx = edx;
    for (i = 0; i < count; ++i) {
        svm_captures[i].leaf1.ebx =
            (svm_captures[i].leaf1.ebx & UINT32_C(0xff000000)) | ebx;
        svm_captures[i].leaf1.edx = edx;
    }
}

static void svm_all_address_ecx(uint32_t count, uint32_t ecx)
{
    uint32_t i;
    for (i = 0; i < count; ++i)
        svm_captures[i].address_leaf.ecx = ecx;
}

/* Gives capture index the x2APIC ID id, and its low byte as the initial
 * APIC ID. */
static void svm_test_move_lp(uint32_t index, uint32_t id)
{
    svm_captures[index].x2apic_id = id;
    svm_captures[index].leaf1.ebx =
        (svm_captures[index].leaf1.ebx & UINT32_C(0x00ffffff)) |
        ((id & 0xffu) << 24);
}

/* Vol. 3 Table E-5 and section E.5.2: the captured LPs are whole packages
 * of NC+1 threads. Fn0000_0001 HTT and LogicalProcessorCount must agree
 * with NC, and the x2APIC ID above its low ApicIdSize bits names the
 * package. With ApicIdSize 0, the legacy method, LapisID treats every LP
 * as a package of its own, which is stricter than E.5.2 (MNLP = NC+1).
 * Each failure is LP_SET_INVALID for the set, with no LP index. */
static int test_svm_capability_gate_topology(void)
{
    const lapisid_status audit = LAPISID_STATUS_AUDIT_REQUIRED;
    const lapisid_svm_gate_reason set_invalid = LAPISID_SVM_GATE_LP_SET_INVALID;
    const uint32_t none = LAPISID_LP_INDEX_UNKNOWN;
    lapisid_svm_capability capability;
    uint32_t i;
    svm_test_profile();

    /* One LP per package: HTT clear and NC 0, whatever the reserved
     * LogicalProcessorCount holds (16, then 0). */
    svm_test_packages(1, 1, 0);
    REQUIRE(svm_gate_passes(1, &capability) == 0);
    REQUIRE(capability.logical_processor_count == 1);
    svm_test_leaf1(1, UINT32_C(0x00000800), UINT32_C(0x078bfbff));
    REQUIRE(svm_gate_passes(1, &capability) == 0);
    svm_test_packages(4, 1, 0);
    REQUIRE(svm_gate_passes(4, &capability) == 0);
    /* HTT clear with NC 1, and HTT set with NC 0 and LogicalProcessorCount
     * 1: neither is a package Table E-5 describes. */
    svm_test_packages(2, 2, 1);
    svm_test_leaf1(2, UINT32_C(0x00020800), UINT32_C(0x078bfbff));
    REQUIRE(svm_gate_fails(2, audit, set_invalid, none) == 0);
    svm_test_packages(1, 1, 0);
    svm_test_leaf1(1, UINT32_C(0x00010800), UINT32_C(0x178bfbff));
    REQUIRE(svm_gate_fails(1, audit, set_invalid, none) == 0);
    /* With HTT set LogicalProcessorCount is NC+1: an NC that understates the
     * 16-thread package fails even for a set that would fill the smaller
     * package (eight LPs with NC 7), and so does one that overstates it. */
    svm_test_packages(16, 16, 4);
    REQUIRE(svm_gate_passes(16, &capability) == 0);
    svm_all_address_ecx(16, UINT32_C(0x3007));
    REQUIRE(svm_gate_fails(16, audit, set_invalid, none) == 0);
    REQUIRE(svm_gate_fails(8, audit, set_invalid, none) == 0);
    svm_all_address_ecx(16, UINT32_C(0x4000));
    REQUIRE(svm_gate_fails(16, audit, set_invalid, none) == 0);
    svm_all_address_ecx(16, UINT32_C(0x401f));
    REQUIRE(svm_gate_fails(16, audit, set_invalid, none) == 0);
    /* LogicalProcessorCount has eight bits, so a 256-thread package cannot
     * state its size and is refused; 144 threads with ApicIdSize 8 pass. */
    svm_test_packages(256, 256, 8);
    REQUIRE(svm_gate_fails(256, audit, set_invalid, none) == 0);
    svm_test_packages(144, 144, 8);
    REQUIRE(svm_gate_passes(144, &capability) == 0);
    /* Half of those 144 moved to the next package (IDs 100h..147h): the
     * count still fits, the packages do not. */
    for (i = 72; i < 144u; ++i)
        svm_test_move_lp(i, i + 184u);
    REQUIRE(svm_gate_fails(144, audit, set_invalid, none) == 0);
    /* Eight LPs from each of two 16-thread packages (IDs 0..7, 10h..17h);
     * as two 8-thread packages the same IDs pass. */
    svm_test_packages(16, 16, 4);
    for (i = 8; i < 16u; ++i)
        svm_test_move_lp(i, i + 8u);
    REQUIRE(svm_gate_fails(16, audit, set_invalid, none) == 0);
    svm_test_packages(16, 8, 3);
    for (i = 8; i < 16u; ++i)
        svm_test_move_lp(i, i + 8u);
    REQUIRE(svm_gate_passes(16, &capability) == 0);
    /* NC 7 with ApicIdSize 4: IDs 0..15 are one package of sixteen. */
    svm_test_packages(16, 8, 4);
    REQUIRE(svm_gate_fails(16, audit, set_invalid, none) == 0);
    /* Two 16-thread packages grouped by ID: 32 LPs pass and 24 do not.
     * Captured interleaved (capture i is ID (i % 2) * 16 + i / 2) they
     * still pass: membership goes by ID, not by capture order. */
    svm_test_packages(32, 16, 4);
    REQUIRE(svm_gate_passes(32, &capability) == 0);
    REQUIRE(svm_gate_fails(24, audit, set_invalid, none) == 0);
    for (i = 0; i < 32u; ++i)
        svm_test_move_lp(i, (i % 2u) * 16u + i / 2u);
    REQUIRE(svm_gate_passes(32, &capability) == 0);
    /* Every package is counted, not only one holding local ID 0: package 1
     * without ID 10h (31 LPs), and the lab's package without ID 0 (IDs
     * 1..15). */
    svm_test_packages(32, 16, 4);
    for (i = 16; i < 31u; ++i)
        svm_test_move_lp(i, i + 1u);
    REQUIRE(svm_gate_fails(31, audit, set_invalid, none) == 0);
    svm_test_packages(16, 16, 4);
    for (i = 0; i < 15u; ++i)
        svm_test_move_lp(i, i + 1u);
    REQUIRE(svm_gate_fails(15, audit, set_invalid, none) == 0);
    /* ApicIdSize 5: 20 LPs in package 0 (IDs 0..13h) and 12 in package 1
     * (IDs 20h..2Bh) are two packages and 32 LPs, but neither holds 16. */
    svm_test_packages(32, 16, 5);
    for (i = 20; i < 32u; ++i)
        svm_test_move_lp(i, i + 12u);
    REQUIRE(svm_gate_fails(32, audit, set_invalid, none) == 0);
    /* ApicIdSize 0 selects the legacy method, for which E.5.2 gives NC+1
     * LPs per package but no package bits. LapisID treats every LP as a
     * package of its own, so with NC above 0 the set is refused, even as
     * whole multiples of NC+1 (the lab's IDs 0..15 among them) or part of
     * one (24 of 32 LPs), and for the 8+8 split (IDs 0..7, 10h..17h) that
     * ApicIdSize 4 refuses above. */
    svm_test_packages(16, 16, 0);
    REQUIRE(svm_gate_fails(16, audit, set_invalid, none) == 0);
    svm_test_packages(32, 16, 0);
    REQUIRE(svm_gate_fails(32, audit, set_invalid, none) == 0);
    REQUIRE(svm_gate_fails(24, audit, set_invalid, none) == 0);
    svm_test_packages(16, 8, 0);
    REQUIRE(svm_gate_fails(16, audit, set_invalid, none) == 0);
    svm_test_packages(16, 16, 0);
    for (i = 8; i < 16u; ++i)
        svm_test_move_lp(i, i + 8u);
    REQUIRE(svm_gate_fails(16, audit, set_invalid, none) == 0);
    /* An ApicIdSize too small for NC+1: the IDs are distinct, so a package
     * holds at most 2^ApicIdSize of them. Nine threads need ApicIdSize 4. */
    svm_test_packages(16, 16, 3);
    REQUIRE(svm_gate_fails(16, audit, set_invalid, none) == 0);
    svm_test_packages(9, 9, 3);
    REQUIRE(svm_gate_fails(9, audit, set_invalid, none) == 0);
    svm_test_packages(9, 9, 4);
    REQUIRE(svm_gate_passes(9, &capability) == 0);
    REQUIRE(capability.logical_processor_count == 9);
    svm_test_profile();
    return 0;
}

/* Profile v2 (GATE4-01 (b)): the number of captured LPs and their
 * Fn8000_0008_ECX equal the profile's topology. Checked after the LP-set
 * checks, for the set as a whole (no LP index), as AUDIT_REQUIRED. The two
 * captures the LP-set checks cannot refuse are in
 * test_svm_firmware_lp_match. */
static int test_svm_capability_gate_profile_topology(void)
{
    const lapisid_status audit = LAPISID_STATUS_AUDIT_REQUIRED;
    const lapisid_status invalid = LAPISID_STATUS_INVALID_ARGUMENT;
    const lapisid_svm_gate_reason mismatch = LAPISID_SVM_GATE_TOPOLOGY_MISMATCH;
    const uint32_t none = LAPISID_LP_INDEX_UNKNOWN;
    lapisid_svm_capability capability;
    uint32_t bit;

    svm_test_profile();
    svm_test_captures(16);
    REQUIRE(svm_gate_passes(16, &capability) == 0);
    REQUIRE(capability.logical_processor_count == 16);
    /* One LP more or fewer in the profile. */
    svm_profile.topology.logical_processor_count = 15;
    REQUIRE(svm_gate_fails(16, audit, mismatch, none) == 0);
    svm_profile.topology.logical_processor_count = 17;
    REQUIRE(svm_gate_fails(16, audit, mismatch, none) == 0);
    svm_profile.topology.logical_processor_count = 16;
    /* All 32 bits of the profile's Fn8000_0008_ECX: NC, ApicIdSize,
     * PerfTscSize and the reserved bits. A capture with another NC fails
     * at step 2 or 3 already (NC goes with Fn0000_0001); a profile whose NC
     * contradicts its own Fn0000_0001 fails here. */
    for (bit = 0; bit < 32u; ++bit) {
        svm_profile.topology.address_leaf_ecx =
            UINT32_C(0x0000400f) ^ (UINT32_C(1) << bit);
        REQUIRE(svm_gate_fails(16, audit, mismatch, none) == 0);
    }
    svm_profile.topology.address_leaf_ecx = UINT32_C(0x0000400f);
    REQUIRE(svm_gate_passes(16, &capability) == 0);
    /* A profile without a topology, as v1 data would be, or with more LPs
     * than LapisID supports, is invalid. */
    svm_profile.topology.logical_processor_count = 0;
    REQUIRE(svm_gate_fails(16, invalid, LAPISID_SVM_GATE_PROFILE_INVALID,
                           none) == 0);
    svm_profile.topology.logical_processor_count = LAPISID_LP_MAX_COUNT + 1u;
    REQUIRE(svm_gate_fails(16, invalid, LAPISID_SVM_GATE_PROFILE_INVALID,
                           none) == 0);
    /* The LP-set checks come first: fifteen LPs of a sixteen-thread package
     * fail both, and LP_SET_INVALID is reported. */
    svm_profile.topology.logical_processor_count = 16;
    REQUIRE(svm_gate_fails(15, audit, LAPISID_SVM_GATE_LP_SET_INVALID,
                           none) == 0);
    /* One LP per package (HTT clear, NC 0, ApicIdSize 0, ECX 0): every LP
     * is a package of its own, so the LP-set checks pass any subset of the
     * LPs, and the profile's LP count is the gate's only check against an
     * omitted LP. Three of the four LPs fail, and so do the four against a
     * profile of three or five. */
    svm_test_packages(4, 1, 0);
    REQUIRE(svm_profile.topology.address_leaf_ecx == 0);
    REQUIRE(svm_gate_passes(4, &capability) == 0);
    REQUIRE(svm_gate_fails(3, audit, mismatch, none) == 0);
    svm_profile.topology.logical_processor_count = 3;
    REQUIRE(svm_gate_fails(4, audit, mismatch, none) == 0);
    svm_profile.topology.logical_processor_count = 5;
    REQUIRE(svm_gate_fails(4, audit, mismatch, none) == 0);
    /* LAPISID_LP_MAX_COUNT LPs in 128-thread packages. */
    svm_test_captures(LAPISID_LP_MAX_COUNT);
    REQUIRE(svm_gate_passes(LAPISID_LP_MAX_COUNT, &capability) == 0);
    svm_profile.topology.logical_processor_count = LAPISID_LP_MAX_COUNT - 128u;
    REQUIRE(svm_gate_fails(LAPISID_LP_MAX_COUNT, audit, mismatch, none) == 0);
    svm_test_profile();
    svm_test_captures(16);
    return 0;
}

/* GATE4-01 (a). Synthetic firmware lists: MP services entry i is capture i,
 * enabled and healthy, entry 0 the BSP, and Location.Package the x2APIC ID
 * above ApicIdSize. That is EDK2's package whenever its leaf-0Bh shift
 * equals ApicIdSize; with HTT clear EDK2 reports Package 0 for every LP
 * instead (docs/18 §10.4), which a test below pins. The MADT names each LP
 * once with an enabled structure, type 0 below ID FFh and type 9 from FFh
 * on (the fixture's choice). Field values are not from any real table. */
static lapisid_firmware_processor fw_processors[LAPISID_LP_MAX_COUNT + 1];
static lapisid_firmware_processor fw_processors_before[LAPISID_LP_MAX_COUNT + 1];
static lapisid_madt_processor fw_madt[LAPISID_MADT_PROCESSOR_MAX + 1];
static lapisid_madt_processor fw_madt_before[LAPISID_MADT_PROCESSOR_MAX + 1];
static lapisid_svm_lp_capture fw_captures_before[LAPISID_LP_MAX_COUNT];
/* One capture past LAPISID_LP_MAX_COUNT, for a report counted into it. */
static lapisid_svm_lp_capture fw_captures_over[LAPISID_LP_MAX_COUNT + 1];
static uint32_t fw_madt_count;

static void fw_madt_add(uint32_t type, uint32_t apic_id, uint32_t flags)
{
    fw_madt[fw_madt_count].type = type;
    fw_madt[fw_madt_count].apic_id = apic_id;
    fw_madt[fw_madt_count].flags = flags;
    ++fw_madt_count;
}

/* Puts a structure before the current ones, at index 0. */
static void fw_madt_put_first(uint32_t type, uint32_t apic_id, uint32_t flags)
{
    memmove(&fw_madt[1], &fw_madt[0], fw_madt_count * sizeof(fw_madt[0]));
    fw_madt[0].type = type;
    fw_madt[0].apic_id = apic_id;
    fw_madt[0].flags = flags;
    ++fw_madt_count;
}

/* A MADT of count enabled structures for IDs 0..count-1. */
static void fw_madt_ids(uint32_t count)
{
    uint32_t i;
    memset(fw_madt, 0, sizeof(fw_madt));
    fw_madt_count = 0;
    for (i = 0; i < count; ++i)
        fw_madt_add(i < 0xffu ? LAPISID_MADT_TYPE_LOCAL_APIC :
                    LAPISID_MADT_TYPE_LOCAL_X2APIC, i,
                    LAPISID_MADT_FLAG_ENABLED);
}

/* Firmware packages of the first count entries: the ID above shift bits. */
static void fw_mp_packages(uint32_t count, uint32_t shift)
{
    uint32_t i;
    for (i = 0; i < count; ++i)
        fw_processors[i].package =
            (uint32_t)(fw_processors[i].processor_id >> shift);
}

/* Both lists for the first count captures, as described above. */
static void fw_test_lists(uint32_t count)
{
    uint32_t i;
    memset(fw_processors, 0, sizeof(fw_processors));
    memset(fw_madt, 0, sizeof(fw_madt));
    fw_madt_count = 0;
    for (i = 0; i < count; ++i) {
        const uint32_t id = svm_captures[i].x2apic_id;
        fw_processors[i].processor_id = id;
        fw_processors[i].status_flag = LAPISID_MP_STATUS_ENABLED |
            LAPISID_MP_STATUS_HEALTHY | (i == 0 ? LAPISID_MP_STATUS_BSP : 0u);
        fw_madt_add(id < 0xffu ? LAPISID_MADT_TYPE_LOCAL_APIC :
                    LAPISID_MADT_TYPE_LOCAL_X2APIC, id,
                    LAPISID_MADT_FLAG_ENABLED);
    }
    fw_mp_packages(count, (svm_captures[0].address_leaf.ecx >> 12) & 0xfu);
}

/* Requires the given result for count captures, processor_count MP entries
 * and the current MADT, with and without a report, and no write to any
 * input. */
static int fw_match_expect(uint32_t count, uint32_t processor_count,
                           lapisid_status status,
                           lapisid_firmware_lp_reason reason, uint32_t lp,
                           uint32_t entry)
{
    lapisid_firmware_lp_report report;
    memcpy(fw_captures_before, svm_captures, sizeof(fw_captures_before));
    memcpy(fw_processors_before, fw_processors, sizeof(fw_processors_before));
    memcpy(fw_madt_before, fw_madt, sizeof(fw_madt_before));
    report.reason = (lapisid_firmware_lp_reason)99;
    report.logical_processor_index = UINT32_C(0x1234);
    report.firmware_index = UINT32_C(0x5678);
    REQUIRE(lapisid_svm_firmware_lp_match(svm_captures, count, fw_processors,
            processor_count, fw_madt, fw_madt_count, &report) == status);
    REQUIRE(report.reason == reason && report.logical_processor_index == lp &&
            report.firmware_index == entry);
    REQUIRE(lapisid_svm_firmware_lp_match(svm_captures, count, fw_processors,
            processor_count, fw_madt, fw_madt_count,
            (lapisid_firmware_lp_report *)0) == status);
    REQUIRE(memcmp(fw_captures_before, svm_captures,
                   sizeof(fw_captures_before)) == 0);
    REQUIRE(memcmp(fw_processors_before, fw_processors,
                   sizeof(fw_processors_before)) == 0);
    REQUIRE(memcmp(fw_madt_before, fw_madt, sizeof(fw_madt_before)) == 0);
    return 0;
}

static int fw_match_ok(uint32_t count)
{
    return fw_match_expect(count, count, LAPISID_STATUS_OK,
                           LAPISID_FIRMWARE_LP_OK, LAPISID_LP_INDEX_UNKNOWN,
                           LAPISID_LP_INDEX_UNKNOWN);
}

/* A report that overlaps an input returns INVALID_ARGUMENT and leaves the
 * overlapped bytes alone; with the report beside the input, the call runs. */
static int fw_match_overlaps(void)
{
    const lapisid_status invalid = LAPISID_STATUS_INVALID_ARGUMENT;
    struct {
        uint32_t pad;
        lapisid_madt_processor madt[2];
    } before_madt;
    struct {
        lapisid_firmware_lp_report report;
        lapisid_madt_processor madt[2];
    } beside_madt;
    lapisid_firmware_lp_report *report;

    memcpy(fw_captures_before, svm_captures, sizeof(fw_captures_before));
    memcpy(fw_processors_before, fw_processors, sizeof(fw_processors_before));
    memcpy(fw_madt_before, fw_madt, sizeof(fw_madt_before));
    REQUIRE(lapisid_svm_firmware_lp_match(svm_captures, 16, fw_processors, 16,
            fw_madt, 16,
            (lapisid_firmware_lp_report *)(void *)&svm_captures[3]) == invalid);
    REQUIRE(lapisid_svm_firmware_lp_match(svm_captures, 16, fw_processors, 16,
            fw_madt, 16,
            (lapisid_firmware_lp_report *)(void *)&fw_processors[15]) ==
            invalid);
    REQUIRE(lapisid_svm_firmware_lp_match(svm_captures, 16, fw_processors, 16,
            fw_madt, 16, (lapisid_firmware_lp_report *)(void *)&fw_madt[15]) ==
            invalid);
    /* Counted past the bounds: past LAPISID_LP_MAX_COUNT entries and past
     * LAPISID_MADT_PROCESSOR_MAX structures, nothing is written either. */
    REQUIRE(lapisid_svm_firmware_lp_match(svm_captures, 16, fw_processors,
            LAPISID_LP_MAX_COUNT + 1u, fw_madt, 16,
            (lapisid_firmware_lp_report *)(void *)
            &fw_processors[LAPISID_LP_MAX_COUNT]) == invalid);
    REQUIRE(lapisid_svm_firmware_lp_match(svm_captures, 16, fw_processors, 16,
            fw_madt, LAPISID_MADT_PROCESSOR_MAX + 1u,
            (lapisid_firmware_lp_report *)(void *)
            &fw_madt[LAPISID_MADT_PROCESSOR_MAX]) == invalid);
    /* The captures are counted by logical_processor_count alone, not by
     * either list's count. */
    REQUIRE(lapisid_svm_firmware_lp_match(svm_captures, 16, fw_processors, 3,
            fw_madt, 16,
            (lapisid_firmware_lp_report *)(void *)&svm_captures[10]) ==
            invalid);
    REQUIRE(lapisid_svm_firmware_lp_match(svm_captures, 16, fw_processors, 16,
            fw_madt, 2,
            (lapisid_firmware_lp_report *)(void *)&svm_captures[10]) ==
            invalid);
    REQUIRE(memcmp(fw_captures_before, svm_captures,
                   sizeof(fw_captures_before)) == 0);
    REQUIRE(memcmp(fw_processors_before, fw_processors,
                   sizeof(fw_processors_before)) == 0);
    REQUIRE(memcmp(fw_madt_before, fw_madt, sizeof(fw_madt_before)) == 0);
    /* And past LAPISID_LP_MAX_COUNT, as the lists are. */
    memset(fw_captures_over, 0x5a, sizeof(fw_captures_over));
    REQUIRE(lapisid_svm_firmware_lp_match(fw_captures_over,
            LAPISID_LP_MAX_COUNT + 1u, fw_processors, 16, fw_madt, 16,
            (lapisid_firmware_lp_report *)(void *)
            &fw_captures_over[LAPISID_LP_MAX_COUNT]) == invalid);
    REQUIRE(memcmp(&fw_captures_over[LAPISID_LP_MAX_COUNT],
                   &fw_captures_over[0], sizeof(fw_captures_over[0])) == 0);

    /* A report that starts before the MADT copy and runs into it. */
    memset(&before_madt, 0x5a, sizeof(before_madt));
    memcpy(before_madt.madt, fw_madt, sizeof(before_madt.madt));
    REQUIRE(lapisid_svm_firmware_lp_match(svm_captures, 2, fw_processors, 2,
            before_madt.madt, 2,
            (lapisid_firmware_lp_report *)(void *)&before_madt) == invalid);
    REQUIRE(before_madt.pad == UINT32_C(0x5a5a5a5a) &&
            memcmp(before_madt.madt, fw_madt, sizeof(before_madt.madt)) == 0);
    /* With no MADT structure to read, the same report overlaps nothing: the
     * call runs, and the empty MADT names no LP. */
    memset(&before_madt, 0x5a, sizeof(before_madt));
    REQUIRE(lapisid_svm_firmware_lp_match(svm_captures, 2, fw_processors, 2,
            before_madt.madt, 0,
            (lapisid_firmware_lp_report *)(void *)&before_madt) ==
            LAPISID_STATUS_AUDIT_REQUIRED);
    report = (lapisid_firmware_lp_report *)(void *)&before_madt;
    REQUIRE(report->reason == LAPISID_FIRMWARE_LP_MADT_MISSING &&
            report->logical_processor_index == 0 &&
            report->firmware_index == LAPISID_LP_INDEX_UNKNOWN);

    /* A report that ends where the MADT copy starts, and one just past the
     * last structure read, do not overlap: the call runs and reports. Two
     * LPs of the lab's package with ApicIdSize 4 share a package. */
    memcpy(beside_madt.madt, fw_madt, sizeof(beside_madt.madt));
    beside_madt.report.reason = (lapisid_firmware_lp_reason)99;
    REQUIRE(lapisid_svm_firmware_lp_match(svm_captures, 2, fw_processors, 2,
            beside_madt.madt, 2, &beside_madt.report) == LAPISID_STATUS_OK);
    REQUIRE(beside_madt.report.reason == LAPISID_FIRMWARE_LP_OK);
    report = (lapisid_firmware_lp_report *)(void *)&fw_madt[16];
    memset(&fw_madt[16], 0x5a, sizeof(fw_madt[16]));
    REQUIRE(lapisid_svm_firmware_lp_match(svm_captures, 16, fw_processors, 16,
            fw_madt, 16, report) == LAPISID_STATUS_OK);
    REQUIRE(report->reason == LAPISID_FIRMWARE_LP_OK &&
            report->logical_processor_index == LAPISID_LP_INDEX_UNKNOWN &&
            report->firmware_index == LAPISID_LP_INDEX_UNKNOWN);
    memset(&fw_madt[16], 0, sizeof(fw_madt[16]));
    return 0;
}

static int test_svm_firmware_lp_match(void)
{
    const lapisid_status audit = LAPISID_STATUS_AUDIT_REQUIRED;
    const lapisid_status unsupported = LAPISID_STATUS_UNSUPPORTED;
    const lapisid_status invalid = LAPISID_STATUS_INVALID_ARGUMENT;
    const uint32_t none = LAPISID_LP_INDEX_UNKNOWN;
    const uint32_t enabled = LAPISID_MADT_FLAG_ENABLED;
    const uint32_t online = LAPISID_MADT_FLAG_ONLINE_CAPABLE;
    const uint32_t x2apic = LAPISID_MADT_TYPE_LOCAL_X2APIC;
    const uint32_t local_apic = LAPISID_MADT_TYPE_LOCAL_APIC;
    lapisid_svm_capability capability;
    lapisid_firmware_lp_report report;
    uint32_t i;
    svm_test_profile();

    /* The lab model: sixteen LPs in one package (ApicIdSize 4). Sixteen
     * absent processors after them (flags 0: neither usable nor able to be
     * enabled) and a disabled type 9 structure for LP 3 change nothing. */
    svm_test_captures(16);
    REQUIRE(svm_gate_passes(16, &capability) == 0);
    fw_test_lists(16);
    REQUIRE(fw_match_ok(16) == 0);
    for (i = 16; i < 32u; ++i)
        fw_madt_add(local_apic, i, 0);
    fw_madt_add(x2apic, 3, 0);
    REQUIRE(fw_match_ok(16) == 0);
    /* The BSP need not be ProcessorNumber 0; an enabled structure with
     * Online Capable also set is one usable processor; and package numbers
     * may be anything that groups the LPs as the gate does. */
    fw_test_lists(16);
    fw_processors[0].status_flag &= ~LAPISID_MP_STATUS_BSP;
    fw_processors[5].status_flag |= LAPISID_MP_STATUS_BSP;
    fw_madt[7].flags = enabled | online;
    for (i = 0; i < 16u; ++i)
        fw_processors[i].package = 7;
    REQUIRE(fw_match_ok(16) == 0);
    /* LP 7 named only by a structure after the absent ones. */
    fw_test_lists(16);
    fw_madt[7].flags = 0;
    for (i = 16; i < 32u; ++i)
        fw_madt_add(local_apic, i, 0);
    fw_madt_add(x2apic, 7, enabled);
    REQUIRE(fw_match_ok(16) == 0);

    /* Two 16-thread packages captured interleaved (capture i is ID
     * (i % 2) * 16 + i / 2): the MP services follow capture order, the MADT
     * goes by ID, and the firmware numbers the packages 3 and 1. */
    svm_test_packages(32, 16, 4);
    for (i = 0; i < 32u; ++i)
        svm_test_move_lp(i, (i % 2u) * 16u + i / 2u);
    REQUIRE(svm_gate_passes(32, &capability) == 0);
    fw_test_lists(32);
    for (i = 0; i < 32u; ++i)
        fw_processors[i].package = svm_captures[i].x2apic_id < 16u ? 3u : 1u;
    fw_madt_ids(32);
    REQUIRE(fw_match_ok(32) == 0);
    /* Packages are compared capture by capture: package 7 for IDs 18h..1Fh
     * first splits from 10h..17h at LP 17 (ID 18h), and packages of eight
     * IDs (the ID above three bits) first split at LP 16 (ID 8). */
    for (i = 0; i < 32u; ++i) {
        if (svm_captures[i].x2apic_id >= 0x18u)
            fw_processors[i].package = 7;
    }
    REQUIRE(fw_match_expect(32, 32, audit,
            LAPISID_FIRMWARE_LP_PACKAGE_MISMATCH, 17, 17) == 0);
    fw_mp_packages(32, 3);
    REQUIRE(fw_match_expect(32, 32, audit,
            LAPISID_FIRMWARE_LP_PACKAGE_MISMATCH, 16, 16) == 0);
    fw_mp_packages(32, 4);
    REQUIRE(fw_match_ok(32) == 0);
    /* MADT reasons name the capture: LP 1 is ID 10h, which structure 16
     * names. A second enabled structure for it, then that one disabled. */
    fw_madt_add(x2apic, 0x10, enabled);
    REQUIRE(fw_match_expect(32, 32, audit, LAPISID_FIRMWARE_LP_MADT_REPEATED,
                            1, 32) == 0);
    fw_madt_count = 32;
    fw_madt[16].flags = 0;
    REQUIRE(fw_match_expect(32, 32, audit, LAPISID_FIRMWARE_LP_MADT_MISSING,
                            1, none) == 0);

    /* One LP per package (NC 0, ApicIdSize 0): each LP is a package of its
     * own, so two LPs in one firmware package are refused. */
    svm_test_packages(4, 1, 0);
    REQUIRE(svm_gate_passes(4, &capability) == 0);
    fw_test_lists(4);
    REQUIRE(fw_match_ok(4) == 0);
    fw_processors[3].package = fw_processors[2].package;
    REQUIRE(fw_match_expect(4, 4, audit, LAPISID_FIRMWARE_LP_PACKAGE_MISMATCH,
                            3, 3) == 0);
    /* The first LP, in ascending order, that shares a package with any
     * earlier LP in one grouping only: packages {0,1,1,0} fail at LP 2
     * (with LP 1) before LP 3 (with LP 0); {0,1,0,2} at LP 2, whose partner
     * LP 0 is not the LP before it; {0,1,2,1} at LP 3, whose partner is
     * neither LP 0 nor LP 2. */
    fw_processors[0].package = 0;
    fw_processors[1].package = 1;
    fw_processors[2].package = 1;
    fw_processors[3].package = 0;
    REQUIRE(fw_match_expect(4, 4, audit, LAPISID_FIRMWARE_LP_PACKAGE_MISMATCH,
                            2, 2) == 0);
    fw_processors[2].package = 0;
    fw_processors[3].package = 2;
    REQUIRE(fw_match_expect(4, 4, audit, LAPISID_FIRMWARE_LP_PACKAGE_MISMATCH,
                            2, 2) == 0);
    fw_processors[2].package = 2;
    fw_processors[3].package = 1;
    REQUIRE(fw_match_expect(4, 4, audit, LAPISID_FIRMWARE_LP_PACKAGE_MISMATCH,
                            3, 3) == 0);
    /* EDK2's GetProcessorLocationByApicId reports Package 0 for every LP
     * when HTT is clear, as here: step 4 refuses that grouping. */
    for (i = 0; i < 4u; ++i)
        fw_processors[i].package = 0;
    REQUIRE(fw_match_expect(4, 4, audit, LAPISID_FIRMWARE_LP_PACKAGE_MISMATCH,
                            1, 1) == 0);

    /* LAPISID_LP_MAX_COUNT LPs (IDs 0..FFFh in 128-thread packages, type 9
     * from FFh on) and LAPISID_MADT_PROCESSOR_MAX structures, the second
     * half absent processors. A type 0 structure cannot hold ID 12Ch. */
    svm_test_captures(LAPISID_LP_MAX_COUNT);
    REQUIRE(svm_gate_passes(LAPISID_LP_MAX_COUNT, &capability) == 0);
    fw_test_lists(LAPISID_LP_MAX_COUNT);
    while (fw_madt_count < LAPISID_MADT_PROCESSOR_MAX)
        fw_madt_add(x2apic, fw_madt_count, 0);
    REQUIRE(fw_match_ok(LAPISID_LP_MAX_COUNT) == 0);
    fw_madt[300].type = local_apic;
    REQUIRE(fw_match_expect(LAPISID_LP_MAX_COUNT, LAPISID_LP_MAX_COUNT, audit,
            LAPISID_FIRMWARE_LP_MADT_RECORD_INVALID, none, 300) == 0);
    fw_madt[300].type = x2apic;
    fw_madt[LAPISID_MADT_PROCESSOR_MAX - 1u].flags = online;
    REQUIRE(fw_match_expect(LAPISID_LP_MAX_COUNT, LAPISID_LP_MAX_COUNT,
            unsupported, LAPISID_FIRMWARE_LP_MADT_ONLINE_CAPABLE, none,
            LAPISID_MADT_PROCESSOR_MAX - 1u) == 0);

    /* Arguments: bounds, and every array NULL, even with nothing to read. */
    svm_test_captures(16);
    fw_test_lists(16);
    REQUIRE(fw_match_expect(0, 16, invalid,
            LAPISID_FIRMWARE_LP_INVALID_ARGUMENT, none, none) == 0);
    REQUIRE(fw_match_expect(LAPISID_LP_MAX_COUNT + 1u, 16, invalid,
            LAPISID_FIRMWARE_LP_INVALID_ARGUMENT, none, none) == 0);
    REQUIRE(fw_match_expect(16, LAPISID_LP_MAX_COUNT + 1u, invalid,
            LAPISID_FIRMWARE_LP_INVALID_ARGUMENT, none, none) == 0);
    fw_madt_count = LAPISID_MADT_PROCESSOR_MAX + 1u;
    REQUIRE(fw_match_expect(16, 16, invalid,
            LAPISID_FIRMWARE_LP_INVALID_ARGUMENT, none, none) == 0);
    fw_madt_count = 16;
    report.reason = (lapisid_firmware_lp_reason)99;
    REQUIRE(lapisid_svm_firmware_lp_match((const lapisid_svm_lp_capture *)0,
            16, fw_processors, 16, fw_madt, 16, &report) == invalid);
    REQUIRE(report.reason == LAPISID_FIRMWARE_LP_INVALID_ARGUMENT &&
            report.logical_processor_index == none &&
            report.firmware_index == none);
    report.reason = (lapisid_firmware_lp_reason)99;
    REQUIRE(lapisid_svm_firmware_lp_match(svm_captures, 16,
            (const lapisid_firmware_processor *)0, 0, fw_madt, 16, &report) ==
            invalid);
    REQUIRE(report.reason == LAPISID_FIRMWARE_LP_INVALID_ARGUMENT);
    report.reason = (lapisid_firmware_lp_reason)99;
    REQUIRE(lapisid_svm_firmware_lp_match(svm_captures, 16, fw_processors, 16,
            (const lapisid_madt_processor *)0, 0, &report) == invalid);
    REQUIRE(report.reason == LAPISID_FIRMWARE_LP_INVALID_ARGUMENT);
    REQUIRE(lapisid_svm_firmware_lp_match(svm_captures, 16, fw_processors, 16,
            (const lapisid_madt_processor *)0, 0,
            (lapisid_firmware_lp_report *)0) == invalid);
    REQUIRE(fw_match_overlaps() == 0);

    /* Two captures with one x2APIC ID, at the later LP, before any list. */
    svm_captures[9].x2apic_id = svm_captures[4].x2apic_id;
    REQUIRE(fw_match_expect(16, 16, audit,
            LAPISID_FIRMWARE_LP_CAPTURE_REPEATED, 9, none) == 0);
    REQUIRE(fw_match_expect(16, 3, audit,
            LAPISID_FIRMWARE_LP_CAPTURE_REPEATED, 9, none) == 0);
    svm_test_captures(16);
    svm_captures[1].x2apic_id = svm_captures[0].x2apic_id;
    REQUIRE(fw_match_expect(16, 16, audit,
            LAPISID_FIRMWARE_LP_CAPTURE_REPEATED, 1, none) == 0);
    svm_test_captures(16);

    /* MP services: the StatusFlag of every entry, in ascending order, before
     * the count; then each entry's ID and BSP bit; then the BSP. A StatusFlag
     * reason names the entry and no LP. */
    fw_test_lists(16);
    REQUIRE(fw_match_expect(16, 15, audit, LAPISID_FIRMWARE_LP_MP_COUNT,
                            none, none) == 0);
    REQUIRE(fw_match_expect(16, 0, audit, LAPISID_FIRMWARE_LP_MP_COUNT,
                            none, none) == 0);
    /* A seventeenth entry: enabled and healthy, it is counted; unhealthy,
     * disabled, or a BSP that is not enabled, it is refused for its
     * StatusFlag before the count. */
    fw_processors[16].processor_id = 16;
    fw_processors[16].status_flag =
        LAPISID_MP_STATUS_ENABLED | LAPISID_MP_STATUS_HEALTHY;
    REQUIRE(fw_match_expect(16, 17, audit, LAPISID_FIRMWARE_LP_MP_COUNT,
                            none, none) == 0);
    fw_processors[16].status_flag = LAPISID_MP_STATUS_ENABLED;
    REQUIRE(fw_match_expect(16, 17, unsupported,
            LAPISID_FIRMWARE_LP_MP_UNHEALTHY, none, 16) == 0);
    fw_processors[16].status_flag = 0;
    REQUIRE(fw_match_expect(16, 17, unsupported,
            LAPISID_FIRMWARE_LP_MP_DISABLED, none, 16) == 0);
    fw_processors[16].status_flag = LAPISID_MP_STATUS_BSP;
    REQUIRE(fw_match_expect(16, 17, audit,
            LAPISID_FIRMWARE_LP_MP_STATUS_INVALID, none, 16) == 0);
    memset(&fw_processors[16], 0, sizeof(fw_processors[16]));
    /* A bit above bit 2 comes before the count, too; an entry past
     * processor_count is not read. */
    fw_processors[4].status_flag |= UINT32_C(1) << 3;
    REQUIRE(fw_match_expect(16, 16, audit,
            LAPISID_FIRMWARE_LP_MP_STATUS_INVALID, none, 4) == 0);
    REQUIRE(fw_match_expect(16, 15, audit,
            LAPISID_FIRMWARE_LP_MP_STATUS_INVALID, none, 4) == 0);
    REQUIRE(fw_match_expect(16, 4, audit, LAPISID_FIRMWARE_LP_MP_COUNT,
                            none, none) == 0);
    fw_processors[4].status_flag ^= (UINT32_C(1) << 3) | (UINT32_C(1) << 31);
    REQUIRE(fw_match_expect(16, 16, audit,
            LAPISID_FIRMWARE_LP_MP_STATUS_INVALID, none, 4) == 0);
    fw_processors[2].status_flag &= ~LAPISID_MP_STATUS_ENABLED;
    REQUIRE(fw_match_expect(16, 16, unsupported,
            LAPISID_FIRMWARE_LP_MP_DISABLED, none, 2) == 0);
    fw_test_lists(16);
    fw_processors[6].status_flag &= ~LAPISID_MP_STATUS_HEALTHY;
    REQUIRE(fw_match_expect(16, 16, unsupported,
            LAPISID_FIRMWARE_LP_MP_UNHEALTHY, none, 6) == 0);
    /* Every entry's StatusFlag before any entry's ID: a wrong ID at entry 2
     * does not hide entry 6. */
    fw_processors[2].processor_id = 3;
    REQUIRE(fw_match_expect(16, 16, unsupported,
            LAPISID_FIRMWARE_LP_MP_UNHEALTHY, none, 6) == 0);
    fw_processors[2].processor_id = 2;
    /* Within one entry: a StatusFlag MpService.h does not define (a bit
     * above bit 2, or the BSP bit without Enabled), enabled, healthy; then,
     * with the count matched, the ID, then a second BSP. */
    fw_processors[6].processor_id = 7;
    fw_processors[6].status_flag = UINT32_C(1) << 3 | LAPISID_MP_STATUS_BSP;
    REQUIRE(fw_match_expect(16, 16, audit,
            LAPISID_FIRMWARE_LP_MP_STATUS_INVALID, none, 6) == 0);
    fw_processors[6].status_flag = LAPISID_MP_STATUS_BSP;
    REQUIRE(fw_match_expect(16, 16, audit,
            LAPISID_FIRMWARE_LP_MP_STATUS_INVALID, none, 6) == 0);
    fw_processors[6].status_flag |= LAPISID_MP_STATUS_ENABLED;
    REQUIRE(fw_match_expect(16, 16, unsupported,
            LAPISID_FIRMWARE_LP_MP_UNHEALTHY, none, 6) == 0);
    fw_processors[6].status_flag |= LAPISID_MP_STATUS_HEALTHY;
    REQUIRE(fw_match_expect(16, 16, audit,
            LAPISID_FIRMWARE_LP_MP_ID_MISMATCH, 6, 6) == 0);
    fw_processors[6].processor_id = 6;
    REQUIRE(fw_match_expect(16, 16, audit, LAPISID_FIRMWARE_LP_MP_BSP, 6, 6) ==
            0);
    /* A BSP that is not enabled is a StatusFlag MpService.h does not
     * define. */
    fw_test_lists(16);
    fw_processors[0].status_flag &= ~LAPISID_MP_STATUS_ENABLED;
    REQUIRE(fw_match_expect(16, 16, audit,
            LAPISID_FIRMWARE_LP_MP_STATUS_INVALID, none, 0) == 0);
    /* The last entry is checked like the others. */
    fw_test_lists(16);
    fw_processors[15].status_flag |= UINT32_C(1) << 3;
    REQUIRE(fw_match_expect(16, 16, audit,
            LAPISID_FIRMWARE_LP_MP_STATUS_INVALID, none, 15) == 0);
    fw_processors[15].status_flag = LAPISID_MP_STATUS_HEALTHY;
    REQUIRE(fw_match_expect(16, 16, unsupported,
            LAPISID_FIRMWARE_LP_MP_DISABLED, none, 15) == 0);
    fw_processors[15].status_flag = LAPISID_MP_STATUS_ENABLED;
    REQUIRE(fw_match_expect(16, 16, unsupported,
            LAPISID_FIRMWARE_LP_MP_UNHEALTHY, none, 15) == 0);
    fw_processors[15].status_flag |= LAPISID_MP_STATUS_HEALTHY;
    fw_processors[15].processor_id = 0x10;
    REQUIRE(fw_match_expect(16, 16, audit,
            LAPISID_FIRMWARE_LP_MP_ID_MISMATCH, 15, 15) == 0);
    fw_processors[15].processor_id = 15;
    fw_processors[15].status_flag |= LAPISID_MP_STATUS_BSP;
    REQUIRE(fw_match_expect(16, 16, audit, LAPISID_FIRMWARE_LP_MP_BSP, 15, 15) ==
            0);
    /* ProcessorId in all 64 bits. */
    fw_test_lists(16);
    fw_processors[9].processor_id = 10;
    REQUIRE(fw_match_expect(16, 16, audit,
            LAPISID_FIRMWARE_LP_MP_ID_MISMATCH, 9, 9) == 0);
    fw_processors[9].processor_id = UINT64_C(9) | (UINT64_C(1) << 32);
    REQUIRE(fw_match_expect(16, 16, audit,
            LAPISID_FIRMWARE_LP_MP_ID_MISMATCH, 9, 9) == 0);
    /* A second BSP, and none; a later entry's failure comes before the
     * missing BSP. */
    fw_test_lists(16);
    fw_processors[11].status_flag |= LAPISID_MP_STATUS_BSP;
    REQUIRE(fw_match_expect(16, 16, audit, LAPISID_FIRMWARE_LP_MP_BSP, 11, 11) ==
            0);
    fw_processors[11].status_flag &= ~LAPISID_MP_STATUS_BSP;
    fw_processors[0].status_flag &= ~LAPISID_MP_STATUS_BSP;
    REQUIRE(fw_match_expect(16, 16, audit, LAPISID_FIRMWARE_LP_MP_BSP, none,
                            none) == 0);
    fw_processors[12].processor_id = 3;
    REQUIRE(fw_match_expect(16, 16, audit,
            LAPISID_FIRMWARE_LP_MP_ID_MISMATCH, 12, 12) == 0);

    /* Packages: the firmware splitting the lab's package (LPs 8..15 in
     * package 1), and the gate's two 8-thread packages (ApicIdSize 3) put
     * in one firmware package. */
    fw_test_lists(16);
    for (i = 8; i < 16u; ++i)
        fw_processors[i].package = 1;
    REQUIRE(fw_match_expect(16, 16, audit,
            LAPISID_FIRMWARE_LP_PACKAGE_MISMATCH, 8, 8) == 0);
    fw_processors[1].package = 1;
    REQUIRE(fw_match_expect(16, 16, audit,
            LAPISID_FIRMWARE_LP_PACKAGE_MISMATCH, 1, 1) == 0);
    /* ApicIdSize 8: 144 threads in one package (IDs 0..8Fh). */
    svm_test_packages(144, 144, 8);
    REQUIRE(svm_gate_passes(144, &capability) == 0);
    fw_test_lists(144);
    REQUIRE(fw_match_ok(144) == 0);
    fw_processors[143].package = 1;
    REQUIRE(fw_match_expect(144, 144, audit,
            LAPISID_FIRMWARE_LP_PACKAGE_MISMATCH, 143, 143) == 0);
    svm_test_packages(16, 8, 3);
    REQUIRE(svm_gate_passes(16, &capability) == 0);
    fw_test_lists(16);
    REQUIRE(fw_match_ok(16) == 0);
    for (i = 0; i < 16u; ++i)
        fw_processors[i].package = 0;
    REQUIRE(fw_match_expect(16, 16, audit,
            LAPISID_FIRMWARE_LP_PACKAGE_MISMATCH, 8, 8) == 0);

    /* GATE4-01. The platform has two 16-thread packages, IDs 0..0Fh and
     * 10h..1Fh, with ApicIdSize 4. A capture of package 0 alone passes the
     * gate's LP-set checks, and profile v2 refuses it against the platform's
     * profile (32 LPs). Against a profile made from that partial capture,
     * which the gate cannot catch, the gate passes and the firmware lists
     * refuse it: the MP services count 32, and with an MP list that agrees
     * with the capture, the MADT names ID 10h, which no capture reports. */
    svm_test_packages(32, 16, 4);
    fw_test_lists(32);
    REQUIRE(svm_gate_fails(16, audit, LAPISID_SVM_GATE_TOPOLOGY_MISMATCH,
                           none) == 0);
    svm_profile.topology.logical_processor_count = 16;
    REQUIRE(svm_gate_passes(16, &capability) == 0);
    REQUIRE(fw_match_expect(16, 32, audit, LAPISID_FIRMWARE_LP_MP_COUNT, none,
                            none) == 0);
    REQUIRE(fw_match_expect(16, 16, audit, LAPISID_FIRMWARE_LP_MADT_UNKNOWN,
                            none, 16) == 0);
    /* Package 1 disabled in the MP services: its LPs are counted but run no
     * code, so none is captured. That is refused as unsupported at its
     * first entry, not as a count that disagrees with the captures. */
    for (i = 16; i < 32u; ++i)
        fw_processors[i].status_flag = 0;
    REQUIRE(fw_match_expect(16, 32, unsupported,
            LAPISID_FIRMWARE_LP_MP_DISABLED, none, 16) == 0);
    /* ApicIdSize 5 instead of 4 makes IDs 0..7 and 10h..17h one package of
     * sixteen, which the gate's LP-set checks accept. Profile v2 refuses it
     * against the platform's profile by the LP count and by
     * Fn8000_0008_ECX, and by Fn8000_0008_ECX alone. Against a profile made
     * from that capture: the MP services count 32 (the other sixteen, IDs
     * 8..0Fh and 18h..1Fh, enabled and healthy); an MP list of the sixteen
     * with the hardware's packages groups them otherwise; and with packages
     * that agree with the capture, the MADT names ID 8. */
    svm_test_packages(16, 16, 5);
    for (i = 8; i < 16u; ++i)
        svm_test_move_lp(i, i + 8u);
    svm_profile.topology.logical_processor_count = 32;
    svm_profile.topology.address_leaf_ecx = UINT32_C(0x0000400f);
    REQUIRE(svm_gate_fails(16, audit, LAPISID_SVM_GATE_TOPOLOGY_MISMATCH,
                           none) == 0);
    svm_profile.topology.logical_processor_count = 16;
    REQUIRE(svm_gate_fails(16, audit, LAPISID_SVM_GATE_TOPOLOGY_MISMATCH,
                           none) == 0);
    svm_profile.topology.address_leaf_ecx = UINT32_C(0x0000500f);
    REQUIRE(svm_gate_passes(16, &capability) == 0);
    fw_test_lists(16);
    for (i = 16; i < 32u; ++i) {
        fw_processors[i].processor_id = i < 24u ? i - 8u : i;
        fw_processors[i].status_flag =
            LAPISID_MP_STATUS_ENABLED | LAPISID_MP_STATUS_HEALTHY;
    }
    REQUIRE(fw_match_expect(16, 32, audit, LAPISID_FIRMWARE_LP_MP_COUNT, none,
                            none) == 0);
    fw_mp_packages(16, 4);
    fw_madt_ids(32);
    REQUIRE(fw_match_expect(16, 16, audit,
            LAPISID_FIRMWARE_LP_PACKAGE_MISMATCH, 8, 8) == 0);
    fw_mp_packages(16, 5);
    REQUIRE(fw_match_expect(16, 16, audit, LAPISID_FIRMWARE_LP_MADT_UNKNOWN,
                            none, 8) == 0);
    /* Firmware lists that both agree with that capture leave nothing to
     * compare: what both lists omit is outside this check (docs/18 §10). */
    fw_test_lists(16);
    REQUIRE(fw_match_ok(16) == 0);
    /* One LP per package with ProcessorNumber 1 disabled: the captures, of
     * ProcessorNumbers 0, 2 and 3, fail against the platform's profile of
     * four LPs by the LP count, the gate's only check against an omitted LP
     * when every LP is a package of its own. They pass the gate with a
     * profile made on that platform, which runs three LPs, and the disabled
     * entry is refused before any entry is compared with a capture. */
    svm_test_packages(4, 1, 0);
    fw_test_lists(4);
    fw_processors[1].status_flag = 0;
    svm_test_move_lp(1, 2);
    svm_test_move_lp(2, 3);
    REQUIRE(svm_gate_fails(3, audit, LAPISID_SVM_GATE_TOPOLOGY_MISMATCH,
                           none) == 0);
    svm_profile.topology.logical_processor_count = 3;
    REQUIRE(svm_gate_passes(3, &capability) == 0);
    REQUIRE(fw_match_expect(3, 4, unsupported,
            LAPISID_FIRMWARE_LP_MP_DISABLED, none, 1) == 0);

    /* MADT structures in table order: validity first, even for a structure
     * that is not enabled, then Online Capable, then the ID. */
    svm_test_captures(16);
    fw_test_lists(16);
    fw_madt_add(1, 16, 0);
    REQUIRE(fw_match_expect(16, 16, audit,
            LAPISID_FIRMWARE_LP_MADT_RECORD_INVALID, none, 16) == 0);
    fw_madt[16].type = 7;
    REQUIRE(fw_match_expect(16, 16, audit,
            LAPISID_FIRMWARE_LP_MADT_RECORD_INVALID, none, 16) == 0);
    fw_madt[16].type = local_apic;
    fw_madt[16].apic_id = 0x100;
    REQUIRE(fw_match_expect(16, 16, audit,
            LAPISID_FIRMWARE_LP_MADT_RECORD_INVALID, none, 16) == 0);
    fw_madt[16].apic_id = 0xff;
    REQUIRE(fw_match_ok(16) == 0);
    fw_madt[16].type = x2apic;
    fw_madt[16].apic_id = 0x100;
    REQUIRE(fw_match_ok(16) == 0);
    fw_madt[16].flags = UINT32_C(1) << 2;
    REQUIRE(fw_match_expect(16, 16, audit,
            LAPISID_FIRMWARE_LP_MADT_RECORD_INVALID, none, 16) == 0);
    fw_madt[16].flags = enabled | (UINT32_C(1) << 31);
    REQUIRE(fw_match_expect(16, 16, audit,
            LAPISID_FIRMWARE_LP_MADT_RECORD_INVALID, none, 16) == 0);
    fw_madt[16].flags = online;
    REQUIRE(fw_match_expect(16, 16, unsupported,
            LAPISID_FIRMWARE_LP_MADT_ONLINE_CAPABLE, none, 16) == 0);
    /* With Online Capable set as well, a type 7, a type 0 APIC ID above FFh
     * and a Flags bit above bit 1 are still invalid first. */
    fw_madt[16].type = 7;
    REQUIRE(fw_match_expect(16, 16, audit,
            LAPISID_FIRMWARE_LP_MADT_RECORD_INVALID, none, 16) == 0);
    fw_madt[16].type = local_apic;
    REQUIRE(fw_match_expect(16, 16, audit,
            LAPISID_FIRMWARE_LP_MADT_RECORD_INVALID, none, 16) == 0);
    fw_madt[16].type = x2apic;
    fw_madt[16].flags = online | (UINT32_C(1) << 2);
    REQUIRE(fw_match_expect(16, 16, audit,
            LAPISID_FIRMWARE_LP_MADT_RECORD_INVALID, none, 16) == 0);
    fw_madt[16].flags = enabled;
    REQUIRE(fw_match_expect(16, 16, audit, LAPISID_FIRMWARE_LP_MADT_UNKNOWN,
                            none, 16) == 0);
    /* A second enabled structure for LP 3's ID, of either type, names the
     * LP; a disabled one is skipped. */
    fw_madt[16].apic_id = 3;
    REQUIRE(fw_match_expect(16, 16, audit, LAPISID_FIRMWARE_LP_MADT_REPEATED,
                            3, 16) == 0);
    fw_madt[16].type = local_apic;
    REQUIRE(fw_match_expect(16, 16, audit, LAPISID_FIRMWARE_LP_MADT_REPEATED,
                            3, 16) == 0);
    fw_madt[16].flags = 0;
    REQUIRE(fw_match_ok(16) == 0);
    /* The first failing structure in table order decides. */
    fw_madt[16].flags = UINT32_C(1) << 2;
    fw_madt[10].apic_id = 40;
    REQUIRE(fw_match_expect(16, 16, audit, LAPISID_FIRMWARE_LP_MADT_UNKNOWN,
                            none, 10) == 0);
    /* The structure at index 0 is checked like the others. Enabled for
     * LP 0's ID, it names LP 0 first, so LP 0's own structure, now at
     * index 1, repeats it. */
    fw_test_lists(16);
    fw_madt_put_first(local_apic, 0x20, enabled);
    REQUIRE(fw_match_expect(16, 16, audit, LAPISID_FIRMWARE_LP_MADT_UNKNOWN,
                            none, 0) == 0);
    fw_madt[0].type = x2apic;
    fw_madt[0].flags = online;
    REQUIRE(fw_match_expect(16, 16, unsupported,
            LAPISID_FIRMWARE_LP_MADT_ONLINE_CAPABLE, none, 0) == 0);
    fw_madt[0].type = 7;
    REQUIRE(fw_match_expect(16, 16, audit,
            LAPISID_FIRMWARE_LP_MADT_RECORD_INVALID, none, 0) == 0);
    fw_madt[0].type = local_apic;
    fw_madt[0].apic_id = 0;
    fw_madt[0].flags = enabled | (UINT32_C(1) << 2);
    REQUIRE(fw_match_expect(16, 16, audit,
            LAPISID_FIRMWARE_LP_MADT_RECORD_INVALID, none, 0) == 0);
    fw_madt[0].flags = enabled;
    REQUIRE(fw_match_expect(16, 16, audit, LAPISID_FIRMWARE_LP_MADT_REPEATED,
                            0, 1) == 0);
    /* LP 7's structure disabled, or Online Capable but not enabled, and an
     * empty MADT. */
    fw_test_lists(16);
    fw_madt[7].flags = 0;
    REQUIRE(fw_match_expect(16, 16, audit, LAPISID_FIRMWARE_LP_MADT_MISSING,
                            7, none) == 0);
    fw_madt[7].flags = online;
    REQUIRE(fw_match_expect(16, 16, unsupported,
            LAPISID_FIRMWARE_LP_MADT_ONLINE_CAPABLE, none, 7) == 0);
    /* The last LP is checked like the others. */
    fw_madt[7].flags = enabled;
    fw_madt[15].flags = 0;
    REQUIRE(fw_match_expect(16, 16, audit, LAPISID_FIRMWARE_LP_MADT_MISSING,
                            15, none) == 0);
    fw_madt_count = 0;
    REQUIRE(fw_match_expect(16, 16, audit, LAPISID_FIRMWARE_LP_MADT_MISSING,
                            0, none) == 0);

    /* Order of the steps: MP services before packages before the MADT. */
    fw_test_lists(16);
    fw_madt[2].apic_id = 40;
    REQUIRE(fw_match_expect(16, 16, audit, LAPISID_FIRMWARE_LP_MADT_UNKNOWN,
                            none, 2) == 0);
    fw_processors[5].package = 9;
    REQUIRE(fw_match_expect(16, 16, audit,
            LAPISID_FIRMWARE_LP_PACKAGE_MISMATCH, 5, 5) == 0);
    fw_processors[14].status_flag &= ~LAPISID_MP_STATUS_HEALTHY;
    REQUIRE(fw_match_expect(16, 16, unsupported,
            LAPISID_FIRMWARE_LP_MP_UNHEALTHY, none, 14) == 0);
    svm_captures[15].x2apic_id = svm_captures[0].x2apic_id;
    REQUIRE(fw_match_expect(16, 16, audit,
            LAPISID_FIRMWARE_LP_CAPTURE_REPEATED, 15, none) == 0);
    REQUIRE(fw_match_expect(0, 16, invalid,
            LAPISID_FIRMWARE_LP_INVALID_ARGUMENT, none, none) == 0);
    svm_test_profile();
    svm_test_captures(16);
    return 0;
}

/* GATE4-01 (a), the MADT parser (firmware/acpi/madt.h). Tables are built
 * byte by byte from the layout given there (EDK2 Acpi65.h, ACPICA
 * actbl*.h): Signature "APIC", Revision 6, OEM and creator fields that name
 * no vendor, LocalApicAddress FEE00000h and Flags PCAT_COMPAT. Offsets,
 * lengths and type numbers are literals, not the parser's macros, so a
 * wrong macro fails here. No byte comes from a real table. */
#define MADT_TEST_SIZE (44u + 16u * (LAPISID_MADT_PROCESSOR_MAX + 2u) + 64u)
static union {
    uint64_t align;
    uint8_t bytes[MADT_TEST_SIZE];
} madt_test;
static uint8_t madt_test_before[MADT_TEST_SIZE];
static uint32_t madt_test_length;
static lapisid_madt_processor madt_out[LAPISID_MADT_PROCESSOR_MAX + 1];
static lapisid_madt_processor madt_out_before[LAPISID_MADT_PROCESSOR_MAX + 1];
static lapisid_madt_processor madt_out_first[LAPISID_MADT_PROCESSOR_MAX + 1];

/* Objects side by side for the overlap checks; madt_overlaps requires the
 * offsets it relies on. */
struct madt_test_around {
    uint32_t pad[2];
    uint8_t table[52];
    lapisid_madt_report after;
};
struct madt_test_framed {
    lapisid_madt_processor before;
    uint8_t table[52];
    lapisid_madt_processor after;
};
struct madt_test_outputs {
    uint32_t pad[2];
    lapisid_madt_processor processors[2];
    lapisid_madt_result result;
    lapisid_madt_report report;
};

static void madt_store(uint32_t offset, uint64_t value, uint32_t count)
{
    uint32_t i;
    for (i = 0; i < count; ++i)
        madt_test.bytes[offset + i] = (uint8_t)(value >> (8u * i));
}

/* A table of the header alone; madt_seal sets Length and Checksum. */
static void madt_begin(void)
{
    memset(madt_test.bytes, 0, sizeof(madt_test.bytes));
    memcpy(madt_test.bytes, "APIC", 4);
    madt_test.bytes[8] = 6;                      /* Revision */
    memcpy(&madt_test.bytes[10], "LAPSID", 6);   /* OEMID */
    memcpy(&madt_test.bytes[16], "SYNTHETC", 8); /* OEM Table ID */
    madt_store(24, 1, 4);                        /* OEM Revision */
    memcpy(&madt_test.bytes[28], "LPSD", 4);     /* Creator ID */
    madt_store(32, 1, 4);                        /* Creator Revision */
    madt_store(36, UINT32_C(0xfee00000), 4);     /* LocalApicAddress */
    madt_store(40, 1, 4);                        /* Flags: PCAT_COMPAT */
    madt_test_length = 44;
}

/* Appends a structure of the given type and Length, its body zero, and
 * returns its offset. */
static uint32_t madt_add(uint32_t type, uint32_t length)
{
    const uint32_t offset = madt_test_length;
    madt_test.bytes[offset] = (uint8_t)type;
    madt_test.bytes[offset + 1u] = (uint8_t)length;
    madt_test_length += length;
    return offset;
}

/* Processor Local APIC: ACPI Processor UID 2, ApicId 3, Flags 4..7. The
 * UID is never the ID, so reading one for the other fails. */
static uint32_t madt_add_local_apic(uint32_t apic_id, uint32_t flags)
{
    const uint32_t offset = madt_add(0, 8);
    madt_test.bytes[offset + 2u] = (uint8_t)~apic_id;
    madt_test.bytes[offset + 3u] = (uint8_t)apic_id;
    madt_store(offset + 4u, flags, 4);
    return offset;
}

/* Processor Local x2APIC: Reserved 2..3, X2ApicId 4..7, Flags 8..11, ACPI
 * Processor UID 12..15 (never the ID). */
static uint32_t madt_add_x2apic(uint32_t apic_id, uint32_t flags)
{
    const uint32_t offset = madt_add(9, 16);
    madt_store(offset + 4u, apic_id, 4);
    madt_store(offset + 8u, flags, 4);
    madt_store(offset + 12u, ~apic_id, 4);
    return offset;
}

/* Local APIC Address Override: Reserved 2..3, LocalApicAddress 4..11. */
static uint32_t madt_add_override(uint64_t address)
{
    const uint32_t offset = madt_add(5, 12);
    madt_store(offset + 4u, address, 8);
    return offset;
}

/* Sets Length to length, then Checksum so that the madt_test_length bytes
 * built sum to 0. */
static void madt_seal_length(uint32_t length)
{
    uint32_t i;
    uint8_t sum = 0;
    madt_store(4, length, 4);
    madt_test.bytes[9] = 0;
    for (i = 0; i < madt_test_length; ++i)
        sum = (uint8_t)(sum + madt_test.bytes[i]);
    madt_test.bytes[9] = (uint8_t)(0x100u - (uint32_t)sum);
}

static void madt_seal(void)
{
    madt_seal_length(madt_test_length);
}

/* Requires the parse of table[0 .. available), with room for capacity
 * structures, to fail as given, with and without a report, and to write
 * nothing but the report. With room for LAPISID_MADT_PROCESSOR_MAX
 * structures, lapisid_madt_check fails the same way for an empty list
 * (madt.h): it runs the same steps 2 and 3. */
static int madt_fails_in(size_t available, uint32_t capacity,
                         lapisid_status status, lapisid_madt_reason reason,
                         uint32_t offset)
{
    lapisid_madt_report report;
    lapisid_madt_result result;
    lapisid_madt_result result_before;
    memcpy(madt_test_before, madt_test.bytes, sizeof(madt_test_before));
    memset(madt_out, 0xa5, sizeof(madt_out));
    memcpy(madt_out_before, madt_out, sizeof(madt_out_before));
    memset(&result, 0x5a, sizeof(result));
    memcpy(&result_before, &result, sizeof(result));
    report.reason = (lapisid_madt_reason)99;
    report.offset = UINT32_C(0x1234);
    REQUIRE(lapisid_madt_parse(madt_test.bytes, available, madt_out, capacity,
                               &result, &report) == status);
    REQUIRE(report.reason == reason && report.offset == offset);
    REQUIRE(lapisid_madt_parse(madt_test.bytes, available, madt_out, capacity,
                               &result, (lapisid_madt_report *)0) == status);
    REQUIRE(memcmp(madt_test_before, madt_test.bytes,
                   sizeof(madt_test_before)) == 0);
    REQUIRE(memcmp(madt_out_before, madt_out, sizeof(madt_out)) == 0);
    REQUIRE(memcmp(&result_before, &result, sizeof(result)) == 0);
    if (capacity == LAPISID_MADT_PROCESSOR_MAX &&
        status != LAPISID_STATUS_INVALID_ARGUMENT) {
        report.reason = (lapisid_madt_reason)99;
        report.offset = UINT32_C(0x1234);
        REQUIRE(lapisid_madt_check(madt_test.bytes, available, madt_out, 0,
                                   &report) == status);
        REQUIRE(report.reason == reason && report.offset == offset);
        REQUIRE(memcmp(madt_test_before, madt_test.bytes,
                       sizeof(madt_test_before)) == 0);
        REQUIRE(memcmp(madt_out_before, madt_out, sizeof(madt_out)) == 0);
    }
    return 0;
}

static int madt_fails(lapisid_status status, lapisid_madt_reason reason,
                      uint32_t offset)
{
    return madt_fails_in(madt_test_length, LAPISID_MADT_PROCESSOR_MAX, status,
                         reason, offset);
}

/* Requires an OK parse of table[0 .. available) that finds count
 * structures and the given address, with and without a report, and writes
 * processors[0 .. count) and no entry after them. lapisid_madt_check
 * accepts that list and refuses it one entry short (at the structure left
 * over) or, below LAPISID_MADT_PROCESSOR_MAX, one entry long. */
static int madt_parses_in(size_t available, uint32_t capacity, uint32_t count,
                          uint64_t address)
{
    lapisid_madt_report report;
    lapisid_madt_result result;
    lapisid_madt_result again;
    memcpy(madt_test_before, madt_test.bytes, sizeof(madt_test_before));
    memset(madt_out, 0xa5, sizeof(madt_out));
    memcpy(madt_out_before, madt_out, sizeof(madt_out_before));
    memset(&result, 0x5a, sizeof(result));
    report.reason = (lapisid_madt_reason)99;
    report.offset = UINT32_C(0x1234);
    REQUIRE(lapisid_madt_parse(madt_test.bytes, available, madt_out, capacity,
                               &result, &report) == LAPISID_STATUS_OK);
    REQUIRE(report.reason == LAPISID_MADT_OK &&
            report.offset == LAPISID_MADT_OFFSET_NONE);
    REQUIRE(result.processor_count == count &&
            result.local_apic_address == address);
    REQUIRE(memcmp(&madt_out[count], &madt_out_before[count],
                   sizeof(madt_out) - count * sizeof(madt_out[0])) == 0);
    memcpy(madt_out_first, madt_out, sizeof(madt_out_first));
    memset(madt_out, 0xa5, sizeof(madt_out));
    memset(&again, 0x5a, sizeof(again));
    REQUIRE(lapisid_madt_parse(madt_test.bytes, available, madt_out, capacity,
                               &again, (lapisid_madt_report *)0) ==
            LAPISID_STATUS_OK);
    REQUIRE(again.processor_count == count &&
            again.local_apic_address == address);
    REQUIRE(memcmp(madt_out_first, madt_out, sizeof(madt_out)) == 0);
    REQUIRE(lapisid_madt_check(madt_test.bytes, available, madt_out_first,
                               count, &report) == LAPISID_STATUS_OK);
    REQUIRE(report.reason == LAPISID_MADT_OK &&
            report.offset == LAPISID_MADT_OFFSET_NONE);
    if (count != 0) {
        REQUIRE(lapisid_madt_check(madt_test.bytes, available, madt_out_first,
                                   count - 1u, &report) ==
                LAPISID_STATUS_AUDIT_REQUIRED);
        REQUIRE(report.reason == LAPISID_MADT_PROCESSORS_MISMATCH &&
                report.offset != LAPISID_MADT_OFFSET_NONE);
    }
    if (count < LAPISID_MADT_PROCESSOR_MAX) {
        REQUIRE(lapisid_madt_check(madt_test.bytes, available, madt_out_first,
                                   count + 1u, &report) ==
                LAPISID_STATUS_AUDIT_REQUIRED);
        REQUIRE(report.reason == LAPISID_MADT_PROCESSORS_MISMATCH &&
                report.offset == LAPISID_MADT_OFFSET_NONE);
    }
    REQUIRE(memcmp(madt_test_before, madt_test.bytes,
                   sizeof(madt_test_before)) == 0);
    return 0;
}

static int madt_parses(uint32_t count, uint64_t address)
{
    return madt_parses_in(madt_test_length, LAPISID_MADT_PROCESSOR_MAX, count,
                          address);
}

/* Whether processors[k] of the last parse holds the given structure. */
static int madt_entry_is(uint32_t k, uint32_t type, uint32_t apic_id,
                         uint32_t flags)
{
    return madt_out[k].type == type && madt_out[k].apic_id == apic_id &&
        madt_out[k].flags == flags;
}

/* The first count structures of the last parse as the match's MADT. */
static void madt_to_fw(uint32_t count)
{
    memset(fw_madt, 0, sizeof(fw_madt));
    memcpy(fw_madt, madt_out, count * sizeof(madt_out[0]));
    fw_madt_count = count;
}

/* A table shaped like a desktop firmware's, its values synthetic: Local
 * APIC structures for sixteen enabled processors (IDs 0..0Fh, LP i's at
 * offset 44 + 8 * i) and sixteen absent ones (IDs 10h..1Fh, flags 0), two
 * I/O APICs, two interrupt source overrides, a Local APIC NMI for every
 * processor, and an NMI source and a Local x2APIC NMI, which such a table
 * may lack. */
static void madt_desktop(void)
{
    uint32_t i;
    uint32_t offset;
    madt_begin();
    for (i = 0; i < 32u; ++i)
        madt_add_local_apic(i, i < 16u ? LAPISID_MADT_FLAG_ENABLED : 0u);
    offset = madt_add(1, 12);                 /* I/O APIC 21h, GSI 0.. */
    madt_test.bytes[offset + 2u] = 0x21;
    madt_store(offset + 4u, UINT32_C(0xfec00000), 4);
    offset = madt_add(1, 12);                 /* I/O APIC 22h, GSI 24.. */
    madt_test.bytes[offset + 2u] = 0x22;
    madt_store(offset + 4u, UINT32_C(0xfec01000), 4);
    madt_store(offset + 8u, 24, 4);
    offset = madt_add(2, 10);                 /* IRQ 0 to GSI 2 */
    madt_store(offset + 4u, 2, 4);
    offset = madt_add(2, 10);                 /* IRQ 9, level, active low */
    madt_test.bytes[offset + 3u] = 9;
    madt_store(offset + 4u, 9, 4);
    madt_store(offset + 8u, 0xf, 2);
    offset = madt_add(3, 8);                  /* NMI source, GSI 3 */
    madt_store(offset + 4u, 3, 4);
    offset = madt_add(4, 6);                  /* LINT1 of every processor */
    madt_test.bytes[offset + 2u] = 0xff;
    madt_store(offset + 3u, 5, 2);
    madt_test.bytes[offset + 5u] = 1;
    offset = madt_add(0x0a, 12);              /* the same for x2APIC */
    madt_store(offset + 2u, 5, 2);
    madt_store(offset + 4u, UINT32_C(0xffffffff), 4);
    madt_test.bytes[offset + 8u] = 1;
    madt_seal();
}

static lapisid_madt_report *madt_report_at(void *base, size_t offset)
{
    return (lapisid_madt_report *)(void *)((uint8_t *)base + offset);
}

/* Arguments that overlap, one pair at a time: INVALID_ARGUMENT, and nothing
 * written, not even a report that overlaps. Arguments that only touch
 * run. */
static int madt_overlaps(void)
{
    const lapisid_status ok = LAPISID_STATUS_OK;
    const lapisid_status invalid = LAPISID_STATUS_INVALID_ARGUMENT;
    const uint32_t none = LAPISID_MADT_OFFSET_NONE;
    const uint32_t max = LAPISID_MADT_PROCESSOR_MAX;
    uint8_t *const bytes = madt_test.bytes;
    struct madt_test_around around;
    struct madt_test_around around_before;
    struct madt_test_framed framed;
    struct madt_test_framed framed_before;
    struct madt_test_outputs outputs;
    struct madt_test_outputs outputs_before;
    lapisid_madt_report report;
    lapisid_madt_result result;
    lapisid_madt_result result_before;
    lapisid_madt_report *placed;
    uint8_t table[52];

    REQUIRE(offsetof(struct madt_test_around, table) == 8u &&
            offsetof(struct madt_test_around, after) == 60u &&
            offsetof(struct madt_test_framed, table) == 12u &&
            offsetof(struct madt_test_framed, after) == 64u &&
            offsetof(struct madt_test_outputs, processors) == 8u &&
            offsetof(struct madt_test_outputs, result) == 32u &&
            offsetof(struct madt_test_outputs, report) == 48u &&
            sizeof(lapisid_madt_report) == 8u);

    /* One enabled Local APIC structure: 52 bytes. */
    madt_begin();
    madt_add_local_apic(0, LAPISID_MADT_FLAG_ENABLED);
    madt_seal();
    REQUIRE(madt_test_length == 52u);
    memcpy(table, bytes, sizeof(table));
    memset(madt_out, 0xa5, sizeof(madt_out));
    memcpy(madt_out_before, madt_out, sizeof(madt_out_before));
    memset(&result, 0x5a, sizeof(result));
    memcpy(&result_before, &result, sizeof(result));

    /* The report and the table bytes available: running into the table,
     * starting at its last byte available; touching it at either end; and
     * with no byte available, running into it overlaps nothing. */
    memset(&around, 0x5a, sizeof(around));
    memcpy(around.table, table, sizeof(table));
    memcpy(&around_before, &around, sizeof(around));
    REQUIRE(lapisid_madt_parse(around.table, 52, madt_out, max, &result,
                               madt_report_at(&around, 4)) == invalid);
    REQUIRE(lapisid_madt_parse(around.table, 53, madt_out, max, &result,
                               &around.after) == invalid);
    REQUIRE(memcmp(&around, &around_before, sizeof(around)) == 0 &&
            memcmp(madt_out_before, madt_out, sizeof(madt_out)) == 0 &&
            memcmp(&result_before, &result, sizeof(result)) == 0);
    placed = madt_report_at(&around, 0);
    REQUIRE(lapisid_madt_parse(around.table, 52, madt_out, max, &result,
                               placed) == ok);
    REQUIRE(placed->reason == LAPISID_MADT_OK && placed->offset == none &&
            result.processor_count == 1u);
    REQUIRE(lapisid_madt_parse(around.table, 52, madt_out, max, &result,
                               &around.after) == ok);
    REQUIRE(around.after.reason == LAPISID_MADT_OK &&
            around.after.offset == none);
    placed = madt_report_at(&around, 4);
    REQUIRE(lapisid_madt_parse(around.table, 0, madt_out, max, &result,
                               placed) == LAPISID_STATUS_AUDIT_REQUIRED);
    REQUIRE(placed->reason == LAPISID_MADT_TABLE_LENGTH &&
            placed->offset == none);

    /* The report and the capacity entries of processors, counted in whole
     * entries, past LAPISID_MADT_PROCESSOR_MAX too: running into them,
     * inside the last one, inside one past the bound; touching them at
     * either end. */
    memset(madt_out, 0xa5, sizeof(madt_out));
    memcpy(&result, &result_before, sizeof(result));
    memset(&outputs, 0x5a, sizeof(outputs));
    memcpy(&outputs_before, &outputs, sizeof(outputs));
    REQUIRE(lapisid_madt_parse(bytes, 52, outputs.processors, 2, &result,
                               madt_report_at(&outputs, 4)) == invalid);
    REQUIRE(lapisid_madt_parse(bytes, 52, madt_out, 16, &result,
                               madt_report_at(&madt_out[15], 4)) == invalid);
    REQUIRE(lapisid_madt_parse(bytes, 52, madt_out, max + 1u, &result,
                               madt_report_at(&madt_out[max], 0)) == invalid);
    REQUIRE(memcmp(&outputs, &outputs_before, sizeof(outputs)) == 0 &&
            memcmp(madt_out_before, madt_out, sizeof(madt_out)) == 0 &&
            memcmp(&result_before, &result, sizeof(result)) == 0);
    placed = madt_report_at(&outputs, 0);
    REQUIRE(lapisid_madt_parse(bytes, 52, outputs.processors, 2, &result,
                               placed) == ok);
    REQUIRE(placed->reason == LAPISID_MADT_OK && result.processor_count == 1u &&
            outputs.processors[0].flags == LAPISID_MADT_FLAG_ENABLED);
    placed = madt_report_at(&madt_out[16], 0);
    REQUIRE(lapisid_madt_parse(bytes, 52, madt_out, 16, &result, placed) ==
            ok);
    REQUIRE(placed->reason == LAPISID_MADT_OK && placed->offset == none);

    /* The report and *result: inside its second half, running into it;
     * right after it. */
    memset(madt_out, 0xa5, sizeof(madt_out));
    memset(&outputs, 0x5a, sizeof(outputs));
    REQUIRE(lapisid_madt_parse(bytes, 52, madt_out, max, &outputs.result,
                               madt_report_at(&outputs, 40)) == invalid);
    REQUIRE(lapisid_madt_parse(bytes, 52, madt_out, max, &outputs.result,
                               madt_report_at(&outputs, 28)) == invalid);
    REQUIRE(memcmp(&outputs, &outputs_before, sizeof(outputs)) == 0 &&
            memcmp(madt_out_before, madt_out, sizeof(madt_out)) == 0);
    REQUIRE(lapisid_madt_parse(bytes, 52, madt_out, max, &outputs.result,
                               &outputs.report) == ok);
    REQUIRE(outputs.report.reason == LAPISID_MADT_OK &&
            outputs.result.processor_count == 1u &&
            outputs.result.local_apic_address == UINT64_C(0xfee00000));

    /* The processors and the table bytes available: running into the
     * table, starting at its last byte available; touching it at either
     * end. */
    memset(&framed, 0x5a, sizeof(framed));
    memcpy(framed.table, table, sizeof(table));
    memcpy(&framed_before, &framed, sizeof(framed));
    report.reason = (lapisid_madt_reason)99;
    REQUIRE(lapisid_madt_parse(framed.table, 52, &framed.before, 2, &result,
                               &report) == invalid);
    REQUIRE(report.reason == LAPISID_MADT_INVALID_ARGUMENT &&
            report.offset == none);
    REQUIRE(lapisid_madt_parse(framed.table, 53, &framed.after, 1, &result,
                               &report) == invalid);
    REQUIRE(memcmp(&framed, &framed_before, sizeof(framed)) == 0);
    REQUIRE(lapisid_madt_parse(framed.table, 52, &framed.before, 1, &result,
                               &report) == ok);
    REQUIRE(lapisid_madt_parse(framed.table, 52, &framed.after, 1, &result,
                               &report) == ok);
    REQUIRE(framed.before.type == 0 && framed.before.apic_id == 0 &&
            framed.before.flags == LAPISID_MADT_FLAG_ENABLED &&
            framed.after.type == 0 && framed.after.apic_id == 0 &&
            framed.after.flags == LAPISID_MADT_FLAG_ENABLED);

    /* *result and the table bytes available: inside the table, starting at
     * its last byte available, running into it from before; touching it at
     * either end. */
    memcpy(madt_test_before, bytes, sizeof(madt_test_before));
    REQUIRE(lapisid_madt_parse(bytes, 52, madt_out, max,
            (lapisid_madt_result *)(void *)&bytes[40], &report) == invalid);
    REQUIRE(lapisid_madt_parse(bytes, 57, madt_out, max,
            (lapisid_madt_result *)(void *)&bytes[56], &report) == invalid);
    REQUIRE(memcmp(madt_test_before, bytes, sizeof(madt_test_before)) == 0);
    REQUIRE(lapisid_madt_parse(bytes, 56, madt_out, max,
            (lapisid_madt_result *)(void *)&bytes[56], &report) == ok);
    REQUIRE(((lapisid_madt_result *)(void *)&bytes[56])->processor_count ==
            1u);
    memcpy(&bytes[16], table, sizeof(table));
    REQUIRE(lapisid_madt_parse(&bytes[16], 52, madt_out, max,
            (lapisid_madt_result *)(void *)bytes, &report) == ok);
    REQUIRE(((lapisid_madt_result *)(void *)bytes)->processor_count == 1u);
    memcpy(&bytes[8], table, sizeof(table));
    memcpy(madt_test_before, bytes, sizeof(madt_test_before));
    REQUIRE(lapisid_madt_parse(&bytes[8], 52, madt_out, max,
            (lapisid_madt_result *)(void *)bytes, &report) == invalid);
    REQUIRE(memcmp(madt_test_before, bytes, sizeof(madt_test_before)) == 0);

    /* The processors and *result: running into it with capacity 3, and
     * processors that start inside it; touching it with capacity 2. */
    madt_begin();
    madt_add_local_apic(0, LAPISID_MADT_FLAG_ENABLED);
    madt_seal();
    memset(&outputs, 0x5a, sizeof(outputs));
    REQUIRE(lapisid_madt_parse(bytes, 52, outputs.processors, 3,
                               &outputs.result, &report) == invalid);
    REQUIRE(lapisid_madt_parse(bytes, 52,
            (lapisid_madt_processor *)(void *)((uint8_t *)(void *)&outputs +
                                               36),
            1, &outputs.result, &report) == invalid);
    REQUIRE(memcmp(&outputs, &outputs_before, sizeof(outputs)) == 0);
    REQUIRE(lapisid_madt_parse(bytes, 52, outputs.processors, 2,
                               &outputs.result, &report) == ok);
    REQUIRE(outputs.result.processor_count == 1u &&
            outputs.processors[0].flags == LAPISID_MADT_FLAG_ENABLED);
    return 0;
}

static int test_madt_parse_table(void)
{
    const lapisid_status audit = LAPISID_STATUS_AUDIT_REQUIRED;
    const lapisid_status invalid = LAPISID_STATUS_INVALID_ARGUMENT;
    const uint32_t none = LAPISID_MADT_OFFSET_NONE;
    const uint32_t max = LAPISID_MADT_PROCESSOR_MAX;
    const uint64_t lapic = UINT64_C(0xfee00000);
    lapisid_madt_report report;
    lapisid_madt_result result;
    lapisid_madt_result result_before;
    uint32_t i;

    /* The header alone: no structure, and the header's address, which is
     * the 32 bits at 36..39 (Flags after them is not part of it). */
    madt_begin();
    madt_seal();
    REQUIRE(madt_parses(0, lapic) == 0);
    madt_store(36, UINT32_C(0x44332211), 4);
    madt_store(40, UINT32_C(0xffffffff), 4);
    madt_seal();
    REQUIRE(madt_parses(0, UINT64_C(0x44332211)) == 0);

    /* Bytes available: 0 and 43 are too few, 44 hold the header. Bytes
     * after Length are neither summed nor parsed: a processor structure and
     * a Multiprocessor Wakeup structure there change nothing. */
    madt_begin();
    madt_seal();
    REQUIRE(madt_fails_in(0, max, audit, LAPISID_MADT_TABLE_LENGTH, none) ==
            0);
    REQUIRE(madt_fails_in(43, max, audit, LAPISID_MADT_TABLE_LENGTH, none) ==
            0);
    REQUIRE(madt_parses_in(44, max, 0, lapic) == 0);
    madt_add_local_apic(1, LAPISID_MADT_FLAG_ENABLED);
    madt_add(0x10, 16);
    REQUIRE(madt_parses_in(madt_test_length, max, 0, lapic) == 0);

    /* Signature: each byte, the checksum made right again. */
    for (i = 0; i < 4u; ++i) {
        madt_begin();
        madt_test.bytes[i] = (uint8_t)(madt_test.bytes[i] ^ 0x20u);
        madt_seal();
        REQUIRE(madt_fails(audit, LAPISID_MADT_SIGNATURE, none) == 0);
    }

    /* Length, the checksum made right for each: below the header, 0, one
     * past the bytes available, a value whose top byte alone is past them,
     * and the largest. */
    madt_begin();
    madt_seal_length(43);
    REQUIRE(madt_fails(audit, LAPISID_MADT_TABLE_LENGTH, none) == 0);
    madt_seal_length(0);
    REQUIRE(madt_fails(audit, LAPISID_MADT_TABLE_LENGTH, none) == 0);
    madt_seal_length(45);
    REQUIRE(madt_fails(audit, LAPISID_MADT_TABLE_LENGTH, none) == 0);
    madt_seal_length(UINT32_C(0x0100002c));
    REQUIRE(madt_fails_in(64, max, audit, LAPISID_MADT_TABLE_LENGTH, none) ==
            0);
    madt_seal_length(UINT32_MAX);
    REQUIRE(madt_fails(audit, LAPISID_MADT_TABLE_LENGTH, none) == 0);

    /* Checksum: a header byte, the checksum byte, and the last byte inside
     * Length (bit 31 of a processor's flags, which would be copied as it
     * is). */
    madt_begin();
    madt_add_local_apic(0, LAPISID_MADT_FLAG_ENABLED);
    madt_seal();
    REQUIRE(madt_parses(1, lapic) == 0);
    madt_test.bytes[24] = (uint8_t)(madt_test.bytes[24] + 1u);
    REQUIRE(madt_fails(audit, LAPISID_MADT_CHECKSUM, none) == 0);
    madt_seal();
    madt_test.bytes[9] = (uint8_t)(madt_test.bytes[9] + 1u);
    REQUIRE(madt_fails(audit, LAPISID_MADT_CHECKSUM, none) == 0);
    madt_seal();
    madt_test.bytes[51] = 0x80;
    REQUIRE(madt_fails(audit, LAPISID_MADT_CHECKSUM, none) == 0);

    /* Order of the header checks, all before any structure: bytes
     * available, Signature, Length, Checksum. */
    madt_begin();
    madt_add(0x10, 16);
    madt_seal();
    REQUIRE(madt_fails(LAPISID_STATUS_UNSUPPORTED, LAPISID_MADT_WAKEUP_MAILBOX,
                       44) == 0);
    madt_test.bytes[20] = (uint8_t)(madt_test.bytes[20] ^ 1u);
    REQUIRE(madt_fails(audit, LAPISID_MADT_CHECKSUM, none) == 0);
    madt_store(4, 61, 4);
    REQUIRE(madt_fails(audit, LAPISID_MADT_TABLE_LENGTH, none) == 0);
    madt_test.bytes[0] = 0x46;
    REQUIRE(madt_fails(audit, LAPISID_MADT_SIGNATURE, none) == 0);
    REQUIRE(madt_fails_in(43, max, audit, LAPISID_MADT_TABLE_LENGTH, none) ==
            0);

    /* Arguments, before any byte is read: capacity 0 or past
     * LAPISID_MADT_PROCESSOR_MAX, whatever the table holds; the capacity is
     * the room given, not the count found. */
    madt_begin();
    madt_seal();
    REQUIRE(madt_fails_in(44, 0, invalid, LAPISID_MADT_INVALID_ARGUMENT,
                          none) == 0);
    madt_add_local_apic(0, LAPISID_MADT_FLAG_ENABLED);
    madt_seal();
    REQUIRE(madt_fails_in(madt_test_length, 0, invalid,
                          LAPISID_MADT_INVALID_ARGUMENT, none) == 0);
    REQUIRE(madt_fails_in(madt_test_length, max + 1u, invalid,
                          LAPISID_MADT_INVALID_ARGUMENT, none) == 0);
    REQUIRE(madt_parses_in(madt_test_length, 1, 1, lapic) == 0);
    REQUIRE(madt_parses_in(madt_test_length, max, 1, lapic) == 0);
    /* Each pointer NULL, even with nothing to read. */
    memset(madt_out, 0xa5, sizeof(madt_out));
    memcpy(madt_out_before, madt_out, sizeof(madt_out_before));
    memset(&result, 0x5a, sizeof(result));
    memcpy(&result_before, &result, sizeof(result));
    report.reason = (lapisid_madt_reason)99;
    report.offset = 0;
    REQUIRE(lapisid_madt_parse((const uint8_t *)0, madt_test_length, madt_out,
                               max, &result, &report) == invalid);
    REQUIRE(report.reason == LAPISID_MADT_INVALID_ARGUMENT &&
            report.offset == none);
    report.reason = (lapisid_madt_reason)99;
    REQUIRE(lapisid_madt_parse((const uint8_t *)0, 0, madt_out, max, &result,
                               &report) == invalid);
    REQUIRE(report.reason == LAPISID_MADT_INVALID_ARGUMENT);
    report.reason = (lapisid_madt_reason)99;
    REQUIRE(lapisid_madt_parse(madt_test.bytes, madt_test_length,
                               (lapisid_madt_processor *)0, max, &result,
                               &report) == invalid);
    REQUIRE(report.reason == LAPISID_MADT_INVALID_ARGUMENT);
    report.reason = (lapisid_madt_reason)99;
    REQUIRE(lapisid_madt_parse(madt_test.bytes, madt_test_length, madt_out,
                               max, (lapisid_madt_result *)0, &report) ==
            invalid);
    REQUIRE(report.reason == LAPISID_MADT_INVALID_ARGUMENT);
    REQUIRE(lapisid_madt_parse(madt_test.bytes, madt_test_length, madt_out,
                               max, (lapisid_madt_result *)0,
                               (lapisid_madt_report *)0) == invalid);
    REQUIRE(memcmp(madt_out_before, madt_out, sizeof(madt_out)) == 0 &&
            memcmp(&result_before, &result, sizeof(result)) == 0);
    REQUIRE(madt_overlaps() == 0);
    return 0;
}

static int test_madt_parse_structures(void)
{
    const lapisid_status audit = LAPISID_STATUS_AUDIT_REQUIRED;
    const lapisid_status unsupported = LAPISID_STATUS_UNSUPPORTED;
    const uint32_t enabled = LAPISID_MADT_FLAG_ENABLED;
    const uint32_t unknown = LAPISID_LP_INDEX_UNKNOWN;
    const uint32_t max = LAPISID_MADT_PROCESSOR_MAX;
    const uint64_t lapic = UINT64_C(0xfee00000);
    /* Length of each type 00h..0Ah; 0 for 06h..08h (I/O SAPIC, Local SAPIC,
     * Platform Interrupt Source), which are not modeled. */
    static const uint32_t lengths[11] = { 8, 12, 10, 8, 6, 12, 0, 0, 0, 16, 12 };
    static const uint32_t short_types[3] = { 0x00, 0x10, 0x80 };
    lapisid_svm_capability capability;
    uint32_t type;
    uint32_t offset;
    uint32_t i;

    /* The desktop-shaped table: 32 processor structures in table order,
     * the others only measured. Fed to the match with the lab model's
     * capture, it agrees; LP 5's structure disabled names LP 5 missing, and
     * Online Capable instead is refused at that structure. */
    svm_test_profile();
    svm_test_captures(16);
    REQUIRE(svm_gate_passes(16, &capability) == 0);
    madt_desktop();
    REQUIRE(madt_parses(32, lapic) == 0);
    for (i = 0; i < 32u; ++i)
        REQUIRE(madt_entry_is(i, 0, i, i < 16u ? enabled : 0u));
    fw_test_lists(16);
    madt_to_fw(32);
    REQUIRE(fw_match_ok(16) == 0);
    madt_test.bytes[44u + 8u * 5u + 4u] = 0;
    madt_seal();
    REQUIRE(madt_parses(32, lapic) == 0);
    madt_to_fw(32);
    REQUIRE(fw_match_expect(16, 16, audit, LAPISID_FIRMWARE_LP_MADT_MISSING,
                            5, unknown) == 0);
    madt_test.bytes[44u + 8u * 5u + 4u] = 2;
    madt_seal();
    REQUIRE(madt_parses(32, lapic) == 0);
    madt_to_fw(32);
    REQUIRE(fw_match_expect(16, 16, unsupported,
            LAPISID_FIRMWARE_LP_MADT_ONLINE_CAPABLE, unknown, 5) == 0);

    /* Fields little-endian and copied as they are, undefined flag bits too
     * (the match judges them): the x2APIC ID in all 32 bits, the override's
     * address in all 64, after processor structures or before them. */
    madt_begin();
    madt_add_local_apic(0xfe, UINT32_C(0x80000001));
    madt_add_x2apic(UINT32_C(0x04030201), UINT32_C(0x80000003));
    madt_add_override(UINT64_C(0x0807060504030201));
    madt_add_local_apic(0x7f, UINT32_C(0x00020100));
    madt_seal();
    REQUIRE(madt_parses(3, UINT64_C(0x0807060504030201)) == 0);
    REQUIRE(madt_entry_is(0, 0, 0xfe, UINT32_C(0x80000001)) &&
            madt_entry_is(1, 9, UINT32_C(0x04030201), UINT32_C(0x80000003)) &&
            madt_entry_is(2, 0, 0x7f, UINT32_C(0x00020100)));
    madt_begin();
    madt_add_override(UINT64_C(0x000000fdfee00000));
    madt_add_x2apic(UINT32_C(0xfffffffe), enabled);
    madt_seal();
    REQUIRE(madt_parses(1, UINT64_C(0x000000fdfee00000)) == 0);
    REQUIRE(madt_entry_is(0, 9, UINT32_C(0xfffffffe), enabled));

    /* Every type alone, its body zero: 00h..05h, 09h and 0Ah at their
     * Length (a zero override is the address 0); 10h refused as the
     * mailbox; every other type refused as not modeled, whatever its
     * Length. */
    for (type = 0; type < 256u; ++type) {
        const int modeled = type < 11u && lengths[type] != 0;
        madt_begin();
        madt_add(type, modeled ? lengths[type] : 16u);
        madt_seal();
        if (type == 0x10u) {
            REQUIRE(madt_fails(unsupported, LAPISID_MADT_WAKEUP_MAILBOX, 44) ==
                    0);
        } else if (!modeled) {
            REQUIRE(madt_fails(audit, LAPISID_MADT_TYPE_NOT_MODELED, 44) ==
                    0);
        } else if (type == 0u || type == 9u) {
            REQUIRE(madt_parses(1, lapic) == 0);
            REQUIRE(madt_entry_is(0, type, 0, 0));
        } else {
            REQUIRE(madt_parses(0, type == 5u ? UINT64_C(0) : lapic) == 0);
        }
    }
    madt_begin();
    madt_add(0x0b, 82);
    madt_seal();
    REQUIRE(madt_fails(audit, LAPISID_MADT_TYPE_NOT_MODELED, 44) == 0);
    madt_begin();
    madt_add(0xff, 255);
    madt_seal();
    REQUIRE(madt_fails(audit, LAPISID_MADT_TYPE_NOT_MODELED, 44) == 0);

    /* Each modeled type one byte short and one byte long. */
    for (type = 0; type < 11u; ++type) {
        if (lengths[type] == 0)
            continue;
        madt_begin();
        madt_add(type, lengths[type] - 1u);
        madt_seal();
        REQUIRE(madt_fails(audit, LAPISID_MADT_STRUCTURE_LENGTH, 44) == 0);
        madt_begin();
        madt_add(type, lengths[type] + 1u);
        madt_seal();
        REQUIRE(madt_fails(audit, LAPISID_MADT_STRUCTURE_LENGTH, 44) == 0);
    }

    /* Length 0 and 1 would not step past the structure's own Type and
     * Length bytes: refused before the type is looked at, the mailbox's and
     * an OEM type's included. Length 2 is a structure like any other. */
    for (i = 0; i < 6u; ++i) {
        madt_begin();
        offset = madt_add(short_types[i / 2u], 16);
        madt_test.bytes[offset + 1u] = (uint8_t)(i % 2u);
        madt_seal();
        REQUIRE(madt_fails(audit, LAPISID_MADT_STRUCTURE_LENGTH, 44) == 0);
    }
    madt_begin();
    madt_add(0x10, 2);
    madt_seal();
    REQUIRE(madt_fails(unsupported, LAPISID_MADT_WAKEUP_MAILBOX, 44) == 0);
    madt_test.bytes[44] = 0x80;
    madt_seal();
    REQUIRE(madt_fails(audit, LAPISID_MADT_TYPE_NOT_MODELED, 44) == 0);

    /* After the last structure, one byte left, even the mailbox's type;
     * and a Length past the end of the table, even the mailbox's. */
    madt_begin();
    madt_add_local_apic(0, enabled);
    madt_test_length += 1u;
    madt_seal();
    REQUIRE(madt_fails(audit, LAPISID_MADT_STRUCTURE_LENGTH, 52) == 0);
    madt_test.bytes[52] = 0x10;
    madt_seal();
    REQUIRE(madt_fails(audit, LAPISID_MADT_STRUCTURE_LENGTH, 52) == 0);
    madt_begin();
    madt_add_local_apic(0, enabled);
    madt_add(1, 12);
    madt_test_length -= 1u;
    madt_seal();
    REQUIRE(madt_fails(audit, LAPISID_MADT_STRUCTURE_LENGTH, 52) == 0);
    madt_test.bytes[52] = 0x10;
    madt_seal();
    REQUIRE(madt_fails(audit, LAPISID_MADT_STRUCTURE_LENGTH, 52) == 0);

    /* Reserved bytes 2 and 3 of types 09h and 05h, each alone; the
     * reserved fields of the types only measured are not read. */
    for (i = 2; i < 4u; ++i) {
        madt_begin();
        madt_add_local_apic(0, enabled);
        offset = madt_add_x2apic(1, enabled);
        madt_test.bytes[offset + i] = 0x80;
        madt_seal();
        REQUIRE(madt_fails(audit, LAPISID_MADT_STRUCTURE_RESERVED, offset) ==
                0);
        madt_begin();
        madt_add_local_apic(0, enabled);
        offset = madt_add_override(lapic);
        madt_test.bytes[offset + i] = 1;
        madt_seal();
        REQUIRE(madt_fails(audit, LAPISID_MADT_STRUCTURE_RESERVED, offset) ==
                0);
    }
    madt_begin();
    offset = madt_add(1, 12);
    madt_test.bytes[offset + 3u] = 0xff;
    offset = madt_add(0x0a, 12);
    madt_test.bytes[offset + 9u] = 0xff;
    madt_test.bytes[offset + 11u] = 0xff;
    madt_seal();
    REQUIRE(madt_parses(0, lapic) == 0);

    /* A second override, even of the same address and after a processor
     * structure; its reserved bytes are checked first. */
    madt_begin();
    madt_add_override(lapic);
    madt_add_local_apic(0, enabled);
    offset = madt_add_override(lapic);
    madt_seal();
    REQUIRE(madt_fails(audit, LAPISID_MADT_OVERRIDE_REPEATED, offset) == 0);
    madt_test.bytes[offset + 3u] = 1;
    madt_seal();
    REQUIRE(madt_fails(audit, LAPISID_MADT_STRUCTURE_RESERVED, offset) == 0);

    /* Capacity: LAPISID_MADT_PROCESSOR_MAX type 09h structures fill it, in
     * table order. With room for one fewer, or with one structure more,
     * the one that does not fit is refused. */
    madt_begin();
    for (i = 0; i < max; ++i)
        madt_add_x2apic(i, i < LAPISID_LP_MAX_COUNT ? enabled : 0u);
    madt_seal();
    REQUIRE(madt_parses(max, lapic) == 0);
    for (i = 0; i < max; ++i)
        REQUIRE(madt_entry_is(i, 9, i,
                              i < LAPISID_LP_MAX_COUNT ? enabled : 0u));
    REQUIRE(madt_fails_in(madt_test_length, max - 1u, unsupported,
                          LAPISID_MADT_CAPACITY, 44u + 16u * (max - 1u)) == 0);
    offset = madt_add_x2apic(max, 0);
    madt_seal();
    REQUIRE(offset == 44u + 16u * max);
    REQUIRE(madt_fails(unsupported, LAPISID_MADT_CAPACITY, offset) == 0);

    /* Only types 00h and 09h count. Past capacity, a structure's own Length
     * and reserved bytes come first, and a later structure's failure does
     * not count. */
    madt_begin();
    madt_add_local_apic(0, enabled);
    madt_add(1, 12);
    madt_add(2, 10);
    madt_add(4, 6);
    madt_seal();
    REQUIRE(madt_parses_in(madt_test_length, 1, 1, lapic) == 0);
    offset = madt_add_x2apic(1, enabled);
    madt_add(0x10, 16);
    madt_seal();
    REQUIRE(madt_fails_in(madt_test_length, 1, unsupported,
                          LAPISID_MADT_CAPACITY, offset) == 0);
    REQUIRE(madt_fails_in(madt_test_length, 2, unsupported,
                          LAPISID_MADT_WAKEUP_MAILBOX, offset + 16u) == 0);
    madt_test.bytes[offset + 2u] = 1;
    madt_seal();
    REQUIRE(madt_fails_in(madt_test_length, 1, audit,
                          LAPISID_MADT_STRUCTURE_RESERVED, offset) == 0);
    madt_test.bytes[offset + 2u] = 0;
    madt_test.bytes[offset] = 0; /* type 00h, 16 bytes long */
    madt_seal();
    REQUIRE(madt_fails_in(madt_test_length, 1, audit,
                          LAPISID_MADT_STRUCTURE_LENGTH, offset) == 0);

    /* The first failing structure in table order decides. */
    madt_begin();
    madt_add_local_apic(0, enabled);
    offset = madt_add(0x80, 16);
    madt_add(0x10, 16);
    madt_seal();
    REQUIRE(madt_fails(audit, LAPISID_MADT_TYPE_NOT_MODELED, offset) == 0);
    madt_test.bytes[offset] = 0x10;
    madt_test.bytes[offset + 16u] = 0x80;
    madt_seal();
    REQUIRE(madt_fails(unsupported, LAPISID_MADT_WAKEUP_MAILBOX, offset) == 0);
    svm_test_profile();
    svm_test_captures(16);
    return 0;
}

/* lapisid_madt_check (madt.h): the list of the launch evidence checked
 * against the MADT's bytes, without a copy. madt_fails_in and
 * madt_parses_in run it on every table the parser tests above build: with
 * room for LAPISID_MADT_PROCESSOR_MAX structures it fails as the parse
 * fails, and it accepts the list an OK parse gives and refuses that list
 * one entry short or long. Here, the list itself. */
static lapisid_madt_processor madt_list[LAPISID_MADT_PROCESSOR_MAX + 1];
static lapisid_madt_processor madt_list_before[LAPISID_MADT_PROCESSOR_MAX + 1];

/* A 52-byte table and a list of two, with room for a report before, between
 * and after them; test_madt_check requires the offsets. */
struct madt_check_around {
    lapisid_madt_report before;
    uint8_t table[52];
    lapisid_madt_report between;
    lapisid_madt_processor list[2];
    lapisid_madt_report after;
};

static void madt_list_set(uint32_t k, uint32_t type, uint32_t apic_id,
                          uint32_t flags)
{
    madt_list[k].type = type;
    madt_list[k].apic_id = apic_id;
    madt_list[k].flags = flags;
}

/* Requires the check of the first count entries of madt_list against the
 * table built to return status with reason and offset, with and without a
 * report, and to write nothing but the report. */
static int madt_check_is(uint32_t count, lapisid_status status,
                         lapisid_madt_reason reason, uint32_t offset)
{
    lapisid_madt_report report;
    memcpy(madt_test_before, madt_test.bytes, sizeof(madt_test_before));
    memcpy(madt_list_before, madt_list, sizeof(madt_list_before));
    report.reason = (lapisid_madt_reason)99;
    report.offset = UINT32_C(0x1234);
    REQUIRE(lapisid_madt_check(madt_test.bytes, madt_test_length, madt_list,
                               count, &report) == status);
    REQUIRE(report.reason == reason && report.offset == offset);
    REQUIRE(lapisid_madt_check(madt_test.bytes, madt_test_length, madt_list,
                               count, (lapisid_madt_report *)0) == status);
    REQUIRE(memcmp(madt_test_before, madt_test.bytes,
                   sizeof(madt_test_before)) == 0);
    REQUIRE(memcmp(madt_list_before, madt_list, sizeof(madt_list)) == 0);
    return 0;
}

static int test_madt_check(void)
{
    const lapisid_status ok = LAPISID_STATUS_OK;
    const lapisid_status audit = LAPISID_STATUS_AUDIT_REQUIRED;
    const lapisid_status invalid = LAPISID_STATUS_INVALID_ARGUMENT;
    const lapisid_status unsupported = LAPISID_STATUS_UNSUPPORTED;
    const lapisid_madt_reason mismatch = LAPISID_MADT_PROCESSORS_MISMATCH;
    const uint32_t none = LAPISID_MADT_OFFSET_NONE;
    const uint32_t max = LAPISID_MADT_PROCESSOR_MAX;
    const uint32_t enabled = LAPISID_MADT_FLAG_ENABLED;
    struct madt_check_around around;
    struct madt_check_around around_before;
    lapisid_madt_processor saved;
    lapisid_madt_report report;
    lapisid_madt_report *placed;
    uint32_t offsets[3];
    uint32_t offset;
    uint32_t i;

    REQUIRE(offsetof(struct madt_check_around, table) == 8u &&
            offsetof(struct madt_check_around, between) == 60u &&
            offsetof(struct madt_check_around, list) == 68u &&
            offsetof(struct madt_check_around, after) == 92u);

    /* A Local APIC (ID 2, enabled), an I/O APIC, a Local x2APIC (ID 100h,
     * Online Capable), a Local APIC NMI and a Local APIC (ID 3, absent):
     * the list of its three processor structures, in table order. */
    madt_begin();
    offsets[0] = madt_add_local_apic(2, enabled);
    madt_add(1, 12);
    offsets[1] = madt_add_x2apic(0x100, LAPISID_MADT_FLAG_ONLINE_CAPABLE);
    madt_add(4, 6);
    offsets[2] = madt_add_local_apic(3, 0);
    madt_seal();
    memset(madt_list, 0xa5, sizeof(madt_list));
    madt_list_set(0, 0, 2, enabled);
    madt_list_set(1, 9, 0x100, LAPISID_MADT_FLAG_ONLINE_CAPABLE);
    madt_list_set(2, 0, 3, 0);
    REQUIRE(madt_check_is(3, ok, LAPISID_MADT_OK, none) == 0);

    /* Each field of each entry changed alone: the structure it names. The
     * fields are read where madt.h puts them: ApicId at 3 (the UID at 2 is
     * its complement), X2ApicId at 4..7 and Flags at 8..11 (the UID at
     * 12..15 is the ID's complement). */
    for (i = 0; i < 3u; ++i) {
        saved = madt_list[i];
        madt_list[i].type ^= 9u;
        REQUIRE(madt_check_is(3, audit, mismatch, offsets[i]) == 0);
        madt_list[i] = saved;
        madt_list[i].apic_id ^= 0x100u;
        REQUIRE(madt_check_is(3, audit, mismatch, offsets[i]) == 0);
        madt_list[i] = saved;
        madt_list[i].flags ^= UINT32_C(0x80000000);
        REQUIRE(madt_check_is(3, audit, mismatch, offsets[i]) == 0);
        madt_list[i] = saved;
    }

    /* One entry fewer, with the missing structure's values right after
     * them, so that only the count tells: the last structure has no entry.
     * One entry more: the table has fewer, so no offset. The first and
     * the last entry swapped. */
    REQUIRE(madt_check_is(2, audit, mismatch, offsets[2]) == 0);
    madt_list_set(3, 0, 4, enabled);
    REQUIRE(madt_check_is(4, audit, mismatch, none) == 0);
    saved = madt_list[0];
    madt_list[0] = madt_list[2];
    madt_list[2] = saved;
    REQUIRE(madt_check_is(3, audit, mismatch, offsets[0]) == 0);
    madt_list[2] = madt_list[0];
    madt_list[0] = saved;
    REQUIRE(madt_check_is(3, ok, LAPISID_MADT_OK, none) == 0);

    /* The table and its structures are judged before the list: a list that
     * differs and a Multiprocessor Wakeup structure after the last
     * processor structure give the wakeup's refusal; with the checksum
     * broken too, the checksum's. */
    madt_list[0].flags = 0;
    offset = madt_add(0x10, 16);
    madt_seal();
    REQUIRE(madt_check_is(3, unsupported, LAPISID_MADT_WAKEUP_MAILBOX,
                          offset) == 0);
    madt_test.bytes[9] = (uint8_t)(madt_test.bytes[9] + 1u);
    REQUIRE(madt_check_is(3, audit, LAPISID_MADT_CHECKSUM, none) == 0);

    /* No processor structure: no entry passes, one entry has none. */
    madt_begin();
    madt_add(1, 12);
    madt_seal();
    REQUIRE(madt_check_is(0, ok, LAPISID_MADT_OK, none) == 0);
    REQUIRE(madt_check_is(1, audit, mismatch, none) == 0);

    /* The count: LAPISID_MADT_PROCESSOR_MAX goes on to the table, which has
     * one structure; one more is refused before any byte is read, here
     * none available. */
    madt_begin();
    madt_add_local_apic(2, enabled);
    madt_seal();
    madt_list_set(0, 0, 2, enabled);
    REQUIRE(madt_check_is(1, ok, LAPISID_MADT_OK, none) == 0);
    REQUIRE(madt_check_is(max, audit, mismatch, none) == 0);
    REQUIRE(madt_check_is(max + 1u, invalid, LAPISID_MADT_INVALID_ARGUMENT,
                          none) == 0);
    report.reason = (lapisid_madt_reason)99;
    REQUIRE(lapisid_madt_check(madt_test.bytes, 0, madt_list, max + 1u,
                               &report) == invalid);
    REQUIRE(report.reason == LAPISID_MADT_INVALID_ARGUMENT &&
            report.offset == none);
    REQUIRE(lapisid_madt_check(madt_test.bytes, 0, madt_list, max,
                               &report) == audit);
    REQUIRE(report.reason == LAPISID_MADT_TABLE_LENGTH &&
            report.offset == none);
    /* Each pointer NULL, the list's with a count of 0 too. */
    report.reason = (lapisid_madt_reason)99;
    REQUIRE(lapisid_madt_check((const uint8_t *)0, madt_test_length,
                               madt_list, 1, &report) == invalid);
    REQUIRE(report.reason == LAPISID_MADT_INVALID_ARGUMENT &&
            report.offset == none);
    report.reason = (lapisid_madt_reason)99;
    REQUIRE(lapisid_madt_check(madt_test.bytes, madt_test_length,
                               (const lapisid_madt_processor *)0, 0,
                               &report) == invalid);
    REQUIRE(report.reason == LAPISID_MADT_INVALID_ARGUMENT &&
            report.offset == none);
    REQUIRE(lapisid_madt_check((const uint8_t *)0, madt_test_length,
                               madt_list, 1, (lapisid_madt_report *)0) ==
            invalid);

    /* The report and the inputs: running into the table from before and
     * from the gap after it, into the list from that gap and, with a count
     * of 2, from after it. Nothing is written. Touching them, or lying in
     * an entry the count leaves out, the report is written. */
    madt_begin();
    madt_add_local_apic(0, enabled);
    madt_seal();
    REQUIRE(madt_test_length == 52u);
    memset(&around, 0x5a, sizeof(around));
    memcpy(around.table, madt_test.bytes, sizeof(around.table));
    around.list[0].type = 0;
    around.list[0].apic_id = 0;
    around.list[0].flags = enabled;
    around.list[1] = around.list[0];
    memcpy(&around_before, &around, sizeof(around));
    REQUIRE(lapisid_madt_check(around.table, 52, around.list, 1,
                               madt_report_at(&around, 4)) == invalid);
    REQUIRE(lapisid_madt_check(around.table, 52, around.list, 1,
                               madt_report_at(&around, 56)) == invalid);
    REQUIRE(lapisid_madt_check(around.table, 52, around.list, 1,
                               madt_report_at(&around, 64)) == invalid);
    REQUIRE(lapisid_madt_check(around.table, 52, around.list, 2,
                               madt_report_at(&around, 88)) == invalid);
    REQUIRE(memcmp(&around, &around_before, sizeof(around)) == 0);
    REQUIRE(lapisid_madt_check(around.table, 52, around.list, 1,
                               &around.before) == ok);
    REQUIRE(around.before.reason == LAPISID_MADT_OK &&
            around.before.offset == none);
    REQUIRE(lapisid_madt_check(around.table, 52, around.list, 1,
                               &around.between) == ok);
    REQUIRE(around.between.reason == LAPISID_MADT_OK);
    placed = madt_report_at(&around, 80);
    REQUIRE(lapisid_madt_check(around.table, 52, around.list, 1, placed) ==
            ok);
    REQUIRE(placed->reason == LAPISID_MADT_OK && placed->offset == none);
    REQUIRE(lapisid_madt_check(around.table, 52, around.list, 2,
                               &around.after) == audit);
    REQUIRE(around.after.reason == mismatch && around.after.offset == none);
    /* The list counted in whole entries past LAPISID_MADT_PROCESSOR_MAX
     * too: a report in entry LAPISID_MADT_PROCESSOR_MAX of a longer count
     * is refused without a write. */
    memcpy(madt_list_before, madt_list, sizeof(madt_list_before));
    REQUIRE(lapisid_madt_check(madt_test.bytes, madt_test_length, madt_list,
                               max + 1u, madt_report_at(&madt_list[max], 4)) ==
            invalid);
    REQUIRE(memcmp(madt_list_before, madt_list, sizeof(madt_list)) == 0);
    return 0;
}

/* The ACPI snapshot check (firmware/acpi/acpi_tables.h), and the builders
 * the launch fixture uses too. Tables are built byte by byte from the
 * layouts given there (ACPICA actbl.h): offsets, lengths and signatures are
 * literals, not the module's macros, so a wrong macro fails here. The OEM
 * and creator fields name no vendor, the addresses are synthetic, and no
 * byte comes from a real table. */
#define ACPI_TEST_ENTRIES 257u
#define ACPI_TEST_NAMED 8u
#define ACPI_TEST_SLOT 48u
#define ACPI_TEST_XSDT_PA UINT64_C(0x000000017fef0000)

/* Every input of the fixture in one record, so that one copy shows that a
 * check wrote none: the RSDP, the XSDT with room for 257 entries, eight
 * 48-byte slots for the tables it names and room for one table record
 * more than a snapshot may count. */
typedef struct {
    union {
        uint64_t align;
        uint8_t bytes[40];
    } rsdp;
    union {
        uint64_t align;
        uint8_t bytes[36u + 8u * ACPI_TEST_ENTRIES];
    } xsdt;
    union {
        uint64_t align;
        uint8_t bytes[ACPI_TEST_NAMED][ACPI_TEST_SLOT];
    } named;
    lapisid_acpi_table tables[ACPI_TEST_ENTRIES + 1u];
    lapisid_acpi_snapshot snapshot;
} acpi_test_inputs;
static acpi_test_inputs acpi_in;
static acpi_test_inputs acpi_in_before;

static void acpi_put(uint8_t *bytes, uint32_t offset, uint64_t value,
                     uint32_t count)
{
    uint32_t i;
    for (i = 0; i < count; ++i)
        bytes[offset + i] = (uint8_t)(value >> (8u * i));
}

/* Sets bytes[at] so that bytes[0 .. length) sum to 0 modulo 256. */
static void acpi_sum_to_zero(uint8_t *bytes, uint32_t length, uint32_t at)
{
    uint32_t i;
    uint8_t sum = 0;
    bytes[at] = 0;
    for (i = 0; i < length; ++i)
        sum = (uint8_t)(sum + bytes[i]);
    bytes[at] = (uint8_t)(0x100u - (uint32_t)sum);
}

/* A table of length bytes: the description header (Signature 0..3, Length
 * 4..7, Revision 8, Checksum 9, OEMID 10..15, OEM Table ID 16..23, OEM
 * Revision 24..27, Creator ID 28..31, Creator Revision 32..35), then body
 * bytes that are never 0, so that the last byte counts in the checksum. */
static void acpi_header(uint8_t *bytes, const char *signature, uint32_t length)
{
    uint32_t i;
    for (i = 36; i < length; ++i)
        bytes[i] = (uint8_t)(0x11u + i % 0xc0u);
    memset(bytes, 0, 36);
    memcpy(bytes, signature, 4);
    acpi_put(bytes, 4, length, 4);
    bytes[8] = 1;
    memcpy(&bytes[10], "LAPSID", 6);
    memcpy(&bytes[16], "SYNTHETC", 8);
    acpi_put(bytes, 24, 1, 4);
    memcpy(&bytes[28], "LPSD", 4);
    acpi_put(bytes, 32, 1, 4);
    acpi_sum_to_zero(bytes, length, 9);
}

/* Checksum 8 over the first 20 bytes, then ExtendedChecksum 32 over all
 * 36. */
static void acpi_rsdp_seal(uint8_t *rsdp)
{
    acpi_sum_to_zero(rsdp, 20, 8);
    acpi_sum_to_zero(rsdp, 36, 32);
}

/* An ACPI 2.0+ RSDP naming the XSDT at xsdt: Signature "RSD PTR ", OEMID
 * 9..14, Revision 15 = 2, RsdtAddress 16..19 = 7FEE0000h (its last byte
 * not 0), Length 20..23 = 36, XsdtAddress 24..31, Reserved 33..35. */
static void acpi_rsdp_build(uint8_t *rsdp, uint64_t xsdt)
{
    memset(rsdp, 0, 36);
    memcpy(rsdp, "RSD PTR ", 8);
    memcpy(&rsdp[9], "LAPSID", 6);
    rsdp[15] = 2;
    acpi_put(rsdp, 16, UINT32_C(0x7fee0000), 4);
    acpi_put(rsdp, 20, 36, 4);
    acpi_put(rsdp, 24, xsdt, 8);
    acpi_rsdp_seal(rsdp);
}

/* An XSDT of entries[0 .. count), sealed. */
static void acpi_xsdt_build(uint8_t *xsdt, const uint64_t *entries,
                            uint32_t count)
{
    uint32_t k;
    acpi_header(xsdt, "XSDT", 36u + 8u * count);
    for (k = 0; k < count; ++k)
        acpi_put(xsdt, 36u + 8u * k, entries[k], 8);
    acpi_sum_to_zero(xsdt, 36u + 8u * count, 9);
}

/* The address of table j (from 1) of the fixtures. */
static uint64_t acpi_test_pa(uint32_t j)
{
    return UINT64_C(0x000000017ff00000) + UINT64_C(0x1000) * j;
}

/* Table j's bytes, writable: the XSDT for 0, slot j - 1 otherwise. */
static uint8_t *acpi_test_table(uint32_t j)
{
    return j == 0 ? acpi_in.xsdt.bytes : acpi_in.named.bytes[j - 1u];
}

static void acpi_test_record(uint32_t j, uint64_t address, uint32_t length)
{
    acpi_in.tables[j].bytes = acpi_test_table(j);
    acpi_in.tables[j].physical_address = address;
    acpi_in.tables[j].length = length;
    acpi_in.tables[j].reserved = 0;
}

/* The XSDT rebuilt with entries[0 .. count), its record's length too. */
static void acpi_test_entries(const uint64_t *entries, uint32_t count)
{
    acpi_xsdt_build(acpi_in.xsdt.bytes, entries, count);
    acpi_in.tables[0].length = 36u + 8u * count;
}

/* The fixture: the RSDP, and the XSDT at ACPI_TEST_XSDT_PA naming six
 * tables of 40 bytes, "FACP", "APIC", "HPET", "MCFG", "SSDT" and "ASF!",
 * table j at acpi_test_pa(j); the snapshot of all of them. */
static void acpi_fixture(void)
{
    static const char names[6][5] = {
        "FACP", "APIC", "HPET", "MCFG", "SSDT", "ASF!"
    };
    uint64_t entries[6];
    uint32_t j;
    memset(&acpi_in, 0, sizeof(acpi_in));
    for (j = 1; j <= 6u; ++j) {
        entries[j - 1u] = acpi_test_pa(j);
        acpi_header(acpi_test_table(j), names[j - 1u], 40);
        acpi_test_record(j, entries[j - 1u], 40);
    }
    acpi_test_record(0, ACPI_TEST_XSDT_PA, 0);
    acpi_test_entries(entries, 6);
    acpi_rsdp_build(acpi_in.rsdp.bytes, ACPI_TEST_XSDT_PA);
    acpi_in.snapshot.rsdp = acpi_in.rsdp.bytes;
    acpi_in.snapshot.tables = acpi_in.tables;
    acpi_in.snapshot.rsdp_length = 36;
    acpi_in.snapshot.table_count = 7;
}

/* Byte at of table j made value, the table's checksum made right. */
static void acpi_test_byte(uint32_t j, uint32_t at, uint8_t value)
{
    uint8_t *bytes = acpi_test_table(j);
    bytes[at] = value;
    acpi_sum_to_zero(bytes, acpi_in.tables[j].length, 9);
}

static void acpi_test_name(uint32_t j, const char *signature)
{
    uint32_t i;
    for (i = 0; i < 4u; ++i)
        acpi_test_byte(j, i, (uint8_t)signature[i]);
}

static int acpi_filled(const void *data, size_t size, unsigned char value)
{
    const unsigned char *bytes = (const unsigned char *)data;
    size_t i;
    for (i = 0; i < size; ++i) {
        if (bytes[i] != value)
            return 0;
    }
    return 1;
}

/* Requires the check of snapshot to return status with reason and table,
 * with and without a report: OK with the inventory {madt, tpm, iommu}, any
 * other status with the inventory as it was; and no input to change. */
static int acpi_expect(const lapisid_acpi_snapshot *snapshot,
                       lapisid_status status, lapisid_acpi_reason reason,
                       uint32_t table, uint32_t madt, uint32_t tpm,
                       uint32_t iommu)
{
    lapisid_acpi_inventory inventory;
    lapisid_acpi_report report;
    uint32_t pass;
    memcpy(&acpi_in_before, &acpi_in, sizeof(acpi_in));
    for (pass = 0; pass < 2u; ++pass) {
        memset(&inventory, 0x5a, sizeof(inventory));
        report.reason = (lapisid_acpi_reason)99;
        report.table = UINT32_C(0x1234);
        REQUIRE(lapisid_acpi_snapshot_check(snapshot, &inventory,
                pass == 0 ? &report : (lapisid_acpi_report *)0) == status);
        REQUIRE(pass != 0 || (report.reason == reason &&
                              report.table == table));
        if (status == LAPISID_STATUS_OK)
            REQUIRE(inventory.madt == madt && inventory.tpm == tpm &&
                    inventory.iommu == iommu);
        else
            REQUIRE(acpi_filled(&inventory, sizeof(inventory), 0x5a));
    }
    REQUIRE(memcmp(&acpi_in_before, &acpi_in, sizeof(acpi_in)) == 0);
    return 0;
}

static int acpi_fails(lapisid_status status, lapisid_acpi_reason reason,
                      uint32_t table)
{
    return acpi_expect(&acpi_in.snapshot, status, reason, table, 0, 0, 0);
}

static int acpi_passes(uint32_t madt, uint32_t tpm, uint32_t iommu)
{
    return acpi_expect(&acpi_in.snapshot, LAPISID_STATUS_OK, LAPISID_ACPI_OK,
                       LAPISID_ACPI_INDEX_NONE, madt, tpm, iommu);
}

static int test_acpi_snapshot_fixture(void)
{
    static uint64_t entries[ACPI_TEST_ENTRIES];
    const lapisid_status audit = LAPISID_STATUS_AUDIT_REQUIRED;
    const lapisid_status unsupported = LAPISID_STATUS_UNSUPPORTED;
    const uint32_t none = LAPISID_ACPI_INDEX_NONE;
    uint32_t count;
    uint32_t j;
    uint32_t k;

    /* The records as acpi_tables.h states them, without padding. */
    REQUIRE(sizeof(lapisid_acpi_table) == 24u &&
            sizeof(lapisid_acpi_snapshot) == 24u &&
            sizeof(lapisid_acpi_inventory) == 12u &&
            sizeof(lapisid_acpi_report) == 8u);

    /* The fixture: the MADT is table 2; no TPM interface table and no
     * IOMMU description. */
    acpi_fixture();
    REQUIRE(acpi_passes(2, none, none) == 0);

    /* Entries that are 0 name no table, so the j-th nonzero entry still
     * names table j: a 0 first, in the middle, last, and all three. */
    for (k = 0; k < 4u; ++k) {
        count = 0;
        for (j = 1; j <= 6u; ++j) {
            if ((k == 0u || k == 3u) && j == 1u)
                entries[count++] = 0;
            entries[count++] = acpi_test_pa(j);
            if ((k == 1u || k == 3u) && j == 3u)
                entries[count++] = 0;
        }
        if (k == 2u || k == 3u)
            entries[count++] = 0;
        acpi_fixture();
        acpi_test_entries(entries, count);
        REQUIRE(acpi_passes(2, none, none) == 0);
    }
    /* Entries are read as 8 bytes: table 4 at 2_0000_0000h (its low
     * dword 0) and table 5 at 7FF0_5000h (its high dword 0) are named and
     * bound, and a "TPM2" at the first is found. */
    acpi_fixture();
    acpi_in.tables[4].physical_address = UINT64_C(0x0000000200000000);
    acpi_in.tables[5].physical_address = UINT64_C(0x000000007ff05000);
    for (j = 1; j <= 6u; ++j)
        entries[j - 1u] = acpi_in.tables[j].physical_address;
    acpi_test_entries(entries, 6);
    REQUIRE(acpi_passes(2, none, none) == 0);
    acpi_test_name(4, "TPM2");
    REQUIRE(acpi_passes(2, 4, none) == 0);
    /* Entries that are all 0 name no table, so no MADT. */
    acpi_fixture();
    memset(entries, 0, sizeof(entries));
    acpi_test_entries(entries, 3);
    acpi_in.snapshot.table_count = 1;
    REQUIRE(acpi_fails(audit, LAPISID_ACPI_MADT_MISSING, none) == 0);

    /* The count: one table record fewer or more than the XSDT names (record
     * 7 a valid one), and one more than the nonzero entries when a 0 is
     * among them, which does not count. */
    acpi_fixture();
    acpi_header(acpi_test_table(7), "SSDT", 40);
    acpi_test_record(7, acpi_test_pa(7), 40);
    acpi_in.snapshot.table_count = 6;
    REQUIRE(acpi_fails(audit, LAPISID_ACPI_TABLE_COUNT, 0) == 0);
    acpi_in.snapshot.table_count = 8;
    REQUIRE(acpi_fails(audit, LAPISID_ACPI_TABLE_COUNT, 0) == 0);
    for (k = 0; k < 6u; ++k)
        entries[k] = acpi_test_pa(k + 1u);
    entries[6] = 0;
    acpi_test_entries(entries, 7);
    REQUIRE(acpi_fails(audit, LAPISID_ACPI_TABLE_COUNT, 0) == 0);
    acpi_in.snapshot.table_count = 7;
    REQUIRE(acpi_passes(2, none, none) == 0);

    /* The most entries: 256 that name tables (all but the second one
     * "FACP" copy), so 257 records: OK. A 257th entry, 0: CAPACITY
     * (UNSUPPORTED), judged before the count, with the count holding and
     * with one table record fewer. */
    acpi_fixture();
    for (k = 0; k < 256u; ++k) {
        entries[k] = acpi_test_pa(k + 1u);
        acpi_in.tables[k + 1u].bytes = acpi_test_table(k == 1u ? 2u : 1u);
        acpi_in.tables[k + 1u].physical_address = entries[k];
        acpi_in.tables[k + 1u].length = 40;
        acpi_in.tables[k + 1u].reserved = 0;
    }
    acpi_test_entries(entries, 256);
    acpi_in.snapshot.table_count = 257;
    REQUIRE(acpi_passes(2, none, none) == 0);
    entries[256] = 0;
    acpi_test_entries(entries, 257);
    REQUIRE(acpi_fails(unsupported, LAPISID_ACPI_CAPACITY, 0) == 0);
    acpi_in.snapshot.table_count = 256;
    REQUIRE(acpi_fails(unsupported, LAPISID_ACPI_CAPACITY, 0) == 0);
    return 0;
}

static int test_acpi_snapshot_arguments(void)
{
    const lapisid_status invalid = LAPISID_STATUS_INVALID_ARGUMENT;
    const lapisid_acpi_reason argument = LAPISID_ACPI_INVALID_ARGUMENT;
    const uint32_t none = LAPISID_ACPI_INDEX_NONE;
    lapisid_acpi_snapshot copy;
    lapisid_acpi_report report;
    uint32_t k;

    /* NULL: the snapshot, its RSDP or its table records. */
    acpi_fixture();
    REQUIRE(acpi_expect((const lapisid_acpi_snapshot *)0, invalid, argument,
                        none, 0, 0, 0) == 0);
    copy = acpi_in.snapshot;
    copy.rsdp = (const uint8_t *)0;
    REQUIRE(acpi_expect(&copy, invalid, argument, none, 0, 0, 0) == 0);
    copy = acpi_in.snapshot;
    copy.tables = (const lapisid_acpi_table *)0;
    REQUIRE(acpi_expect(&copy, invalid, argument, none, 0, 0, 0) == 0);
    /* No inventory, with and without a report. */
    memcpy(&acpi_in_before, &acpi_in, sizeof(acpi_in));
    report.reason = (lapisid_acpi_reason)99;
    report.table = 0;
    REQUIRE(lapisid_acpi_snapshot_check(&acpi_in.snapshot,
            (lapisid_acpi_inventory *)0, &report) == invalid);
    REQUIRE(report.reason == argument && report.table == none);
    REQUIRE(lapisid_acpi_snapshot_check(&acpi_in.snapshot,
            (lapisid_acpi_inventory *)0, (lapisid_acpi_report *)0) ==
            invalid);
    REQUIRE(memcmp(&acpi_in_before, &acpi_in, sizeof(acpi_in)) == 0);

    /* The table count: 0, and one past LAPISID_ACPI_TABLE_MAX + 1 with
     * every record valid (the fixture test takes 257). */
    acpi_in.snapshot.table_count = 0;
    REQUIRE(acpi_fails(invalid, argument, none) == 0);
    for (k = 7; k <= ACPI_TEST_ENTRIES; ++k)
        acpi_in.tables[k] = acpi_in.tables[6];
    acpi_in.snapshot.table_count = ACPI_TEST_ENTRIES + 1u;
    REQUIRE(acpi_fails(invalid, argument, none) == 0);

    /* A record without bytes or with its reserved word set, the first and
     * the last, named by the report, before the RSDP (here broken) is
     * read. */
    acpi_fixture();
    acpi_in.rsdp.bytes[0] = 0x58;
    acpi_in.tables[0].bytes = (const uint8_t *)0;
    REQUIRE(acpi_fails(invalid, argument, 0) == 0);
    acpi_in.tables[0].bytes = acpi_test_table(0);
    acpi_in.tables[6].bytes = (const uint8_t *)0;
    REQUIRE(acpi_fails(invalid, argument, 6) == 0);
    acpi_in.tables[6].bytes = acpi_test_table(6);
    acpi_in.tables[0].reserved = UINT32_C(0x80000000);
    REQUIRE(acpi_fails(invalid, argument, 0) == 0);
    acpi_in.tables[0].reserved = 0;
    acpi_in.tables[6].reserved = 1;
    REQUIRE(acpi_fails(invalid, argument, 6) == 0);
    acpi_in.tables[6].reserved = 0;
    /* Two such records: the lower index is named. */
    acpi_in.tables[1].bytes = (const uint8_t *)0;
    acpi_in.tables[5].bytes = (const uint8_t *)0;
    REQUIRE(acpi_fails(invalid, argument, 1) == 0);
    acpi_in.tables[1].bytes = acpi_test_table(1);
    acpi_in.tables[5].bytes = acpi_test_table(5);
    REQUIRE(acpi_fails(LAPISID_STATUS_AUDIT_REQUIRED,
                       LAPISID_ACPI_RSDP_SIGNATURE, none) == 0);
    return 0;
}

static int test_acpi_snapshot_rsdp(void)
{
    static const uint8_t revisions[3] = {1, 3, 0xff};
    static const uint32_t lengths[4] = {
        35, 37, 0x124, UINT32_C(0x01000024)
    };
    const lapisid_status audit = LAPISID_STATUS_AUDIT_REQUIRED;
    const lapisid_status unsupported = LAPISID_STATUS_UNSUPPORTED;
    const uint32_t none = LAPISID_ACPI_INDEX_NONE;
    uint8_t *const rsdp = acpi_in.rsdp.bytes;
    uint32_t i;

    /* rsdp_length below 20 is refused before a byte is read (a broken
     * Signature changes nothing). Revision 0 is ACPI 1.0, which has no
     * XSDT: UNSUPPORTED, with 20 bytes copied or 36. */
    acpi_fixture();
    acpi_in.snapshot.rsdp_length = 19;
    REQUIRE(acpi_fails(audit, LAPISID_ACPI_RSDP_LENGTH, none) == 0);
    rsdp[0] = 0x58;
    REQUIRE(acpi_fails(audit, LAPISID_ACPI_RSDP_LENGTH, none) == 0);
    acpi_fixture();
    rsdp[15] = 0;
    acpi_rsdp_seal(rsdp);
    acpi_in.snapshot.rsdp_length = 20;
    REQUIRE(acpi_fails(unsupported, LAPISID_ACPI_RSDP_REVISION, none) == 0);
    acpi_in.snapshot.rsdp_length = 36;
    REQUIRE(acpi_fails(unsupported, LAPISID_ACPI_RSDP_REVISION, none) == 0);
    /* Revisions 1, 3 and FFh: neither ACPI 1.0 nor one LapisID knows, also
     * with 20 bytes copied. */
    for (i = 0; i < 3u; ++i) {
        acpi_fixture();
        rsdp[15] = revisions[i];
        acpi_rsdp_seal(rsdp);
        REQUIRE(acpi_fails(audit, LAPISID_ACPI_RSDP_REVISION, none) == 0);
        acpi_in.snapshot.rsdp_length = 20;
        REQUIRE(acpi_fails(audit, LAPISID_ACPI_RSDP_REVISION, none) == 0);
    }
    /* Revision 2 with 20, 35 or 37 bytes copied (with 20, a broken
     * extended checksum changes nothing: bytes 20 to 35 are not read); a
     * Length of 35, 37, 124h or 01000024h, the checksums made right. */
    acpi_fixture();
    acpi_in.snapshot.rsdp_length = 20;
    REQUIRE(acpi_fails(audit, LAPISID_ACPI_RSDP_LENGTH, none) == 0);
    rsdp[32] = (uint8_t)(rsdp[32] ^ 1u);
    REQUIRE(acpi_fails(audit, LAPISID_ACPI_RSDP_LENGTH, none) == 0);
    rsdp[32] = (uint8_t)(rsdp[32] ^ 1u);
    acpi_in.snapshot.rsdp_length = 35;
    REQUIRE(acpi_fails(audit, LAPISID_ACPI_RSDP_LENGTH, none) == 0);
    acpi_in.snapshot.rsdp_length = 37;
    REQUIRE(acpi_fails(audit, LAPISID_ACPI_RSDP_LENGTH, none) == 0);
    for (i = 0; i < 4u; ++i) {
        acpi_fixture();
        acpi_put(rsdp, 20, lengths[i], 4);
        acpi_rsdp_seal(rsdp);
        REQUIRE(acpi_fails(audit, LAPISID_ACPI_RSDP_LENGTH, none) == 0);
    }
    /* Signature: each byte, the checksums made right. */
    for (i = 0; i < 8u; ++i) {
        acpi_fixture();
        rsdp[i] = (uint8_t)(rsdp[i] ^ 0x01u);
        acpi_rsdp_seal(rsdp);
        REQUIRE(acpi_fails(audit, LAPISID_ACPI_RSDP_SIGNATURE, none) == 0);
    }
    /* The first 20 bytes not summing to 0 while all 36 do, and the
     * reverse. The first checksum comes before the revision (here 0, the
     * extended checksum made right) and the second before Reserved (here
     * set). */
    acpi_fixture();
    rsdp[8] = (uint8_t)(rsdp[8] + 1u);
    rsdp[32] = (uint8_t)(rsdp[32] - 1u);
    REQUIRE(acpi_fails(audit, LAPISID_ACPI_RSDP_CHECKSUM, none) == 0);
    acpi_fixture();
    rsdp[32] = (uint8_t)(rsdp[32] + 1u);
    REQUIRE(acpi_fails(audit, LAPISID_ACPI_RSDP_CHECKSUM, none) == 0);
    acpi_fixture();
    rsdp[15] = 0;
    acpi_sum_to_zero(rsdp, 36, 32);
    REQUIRE(acpi_fails(audit, LAPISID_ACPI_RSDP_CHECKSUM, none) == 0);
    acpi_fixture();
    rsdp[34] = 1;
    REQUIRE(acpi_fails(audit, LAPISID_ACPI_RSDP_CHECKSUM, none) == 0);
    /* Reserved: each of bytes 33 to 35, the checksums made right. */
    for (i = 33; i < 36u; ++i) {
        acpi_fixture();
        rsdp[i] = 1;
        acpi_rsdp_seal(rsdp);
        REQUIRE(acpi_fails(audit, LAPISID_ACPI_RSDP_RESERVED, none) == 0);
    }
    /* Reserved before XsdtAddress: byte 33 set and the record at another
     * address. */
    acpi_in.tables[0].physical_address ^= 1u;
    REQUIRE(acpi_fails(audit, LAPISID_ACPI_RSDP_RESERVED, none) == 0);
    /* XsdtAddress: 0 with the XSDT's record at 0 too, and one bit off the
     * record's address (bit 0, 32 or 63), judged before the XSDT (here
     * with its checksum broken). */
    acpi_fixture();
    acpi_put(rsdp, 24, 0, 8);
    acpi_rsdp_seal(rsdp);
    acpi_in.tables[0].physical_address = 0;
    REQUIRE(acpi_fails(audit, LAPISID_ACPI_XSDT_ADDRESS, none) == 0);
    for (i = 0; i < 3u; ++i) {
        acpi_fixture();
        acpi_in.tables[0].physical_address ^=
            UINT64_C(1) << (i == 0 ? 0 : i == 1u ? 32 : 63);
        REQUIRE(acpi_fails(audit, LAPISID_ACPI_XSDT_ADDRESS, none) == 0);
    }
    acpi_in.xsdt.bytes[40] = (uint8_t)(acpi_in.xsdt.bytes[40] ^ 1u);
    REQUIRE(acpi_fails(audit, LAPISID_ACPI_XSDT_ADDRESS, none) == 0);
    /* The same in the RSDP's bytes, the record unchanged: bit 40 (byte
     * 29) and bit 63 (byte 31) set, the checksums made right. All eight
     * bytes are read. */
    for (i = 29; i < 32u; i += 2u) {
        acpi_fixture();
        rsdp[i] = (uint8_t)(rsdp[i] ^ (i == 29u ? 0x01u : 0x80u));
        acpi_rsdp_seal(rsdp);
        REQUIRE(acpi_fails(audit, LAPISID_ACPI_XSDT_ADDRESS, none) == 0);
    }
    return 0;
}

static int test_acpi_snapshot_xsdt(void)
{
    const lapisid_status audit = LAPISID_STATUS_AUDIT_REQUIRED;
    uint8_t *const xsdt = acpi_in.xsdt.bytes;
    uint64_t entry = 0;
    uint32_t i;

    /* A record below 36 bytes: refused before the Signature (here broken)
     * is read. */
    acpi_fixture();
    acpi_in.tables[0].length = 35;
    REQUIRE(acpi_fails(audit, LAPISID_ACPI_TABLE_LENGTH, 0) == 0);
    xsdt[0] = 0x52;
    REQUIRE(acpi_fails(audit, LAPISID_ACPI_TABLE_LENGTH, 0) == 0);
    /* 36 bytes reach the Signature. */
    acpi_in.tables[0].length = 36;
    REQUIRE(acpi_fails(audit, LAPISID_ACPI_XSDT_SIGNATURE, 0) == 0);
    /* Signature "RSDT" or "XSDU", the checksum made right: before Length
     * (also wrong in the second case). */
    acpi_fixture();
    acpi_test_name(0, "RSDT");
    REQUIRE(acpi_fails(audit, LAPISID_ACPI_XSDT_SIGNATURE, 0) == 0);
    acpi_fixture();
    acpi_test_name(0, "XSDU");
    REQUIRE(acpi_fails(audit, LAPISID_ACPI_XSDT_SIGNATURE, 0) == 0);
    acpi_in.tables[0].length = 92;
    REQUIRE(acpi_fails(audit, LAPISID_ACPI_XSDT_SIGNATURE, 0) == 0);
    /* Length not the record's: 92 bytes copied of a Length of 84, and 84
     * of a Length of 92, once with the checksum over the 84 bytes right
     * and once broken (Length first). */
    acpi_fixture();
    acpi_in.tables[0].length = 92;
    REQUIRE(acpi_fails(audit, LAPISID_ACPI_TABLE_LENGTH, 0) == 0);
    acpi_fixture();
    acpi_test_byte(0, 4, 92);
    REQUIRE(acpi_fails(audit, LAPISID_ACPI_TABLE_LENGTH, 0) == 0);
    xsdt[9] = (uint8_t)(xsdt[9] + 1u);
    REQUIRE(acpi_fails(audit, LAPISID_ACPI_TABLE_LENGTH, 0) == 0);
    /* Length differing from the record's in one high byte only (bytes 5,
     * 6 and 7 made 1), the checksum made right: all four bytes are
     * read. */
    for (i = 5; i < 8u; ++i) {
        acpi_fixture();
        acpi_test_byte(0, i, 1);
        REQUIRE(acpi_fails(audit, LAPISID_ACPI_TABLE_LENGTH, 0) == 0);
    }
    /* The checksum, broken in the last byte (the top byte of the last
     * entry): refused before an entry is read. */
    acpi_fixture();
    xsdt[83] = (uint8_t)(xsdt[83] ^ 0x80u);
    REQUIRE(acpi_fails(audit, LAPISID_ACPI_TABLE_CHECKSUM, 0) == 0);
    /* No entry (36 bytes), part of one (43) and one and a half (48), each
     * with its checksum right. */
    acpi_fixture();
    acpi_test_entries(&entry, 0);
    acpi_in.snapshot.table_count = 1;
    REQUIRE(acpi_fails(audit, LAPISID_ACPI_TABLE_LENGTH, 0) == 0);
    acpi_fixture();
    acpi_header(xsdt, "XSDT", 43);
    acpi_in.tables[0].length = 43;
    acpi_in.snapshot.table_count = 1;
    REQUIRE(acpi_fails(audit, LAPISID_ACPI_TABLE_LENGTH, 0) == 0);
    /* The checksum is judged before the part entry. */
    xsdt[42] = (uint8_t)(xsdt[42] ^ 1u);
    REQUIRE(acpi_fails(audit, LAPISID_ACPI_TABLE_CHECKSUM, 0) == 0);
    acpi_fixture();
    acpi_header(xsdt, "XSDT", 48);
    acpi_put(xsdt, 36, acpi_test_pa(1), 8);
    acpi_sum_to_zero(xsdt, 48, 9);
    acpi_in.tables[0].length = 48;
    acpi_in.snapshot.table_count = 2;
    REQUIRE(acpi_fails(audit, LAPISID_ACPI_TABLE_LENGTH, 0) == 0);
    return 0;
}

static int test_acpi_snapshot_tables(void)
{
    static const uint8_t refused[13] = {
        0x00, 0x20, 0x22, 0x2f, 0x3a, 0x40, 0x5b, 0x5e, 0x60, 0x61, 0x7f,
        0x80, 0xff
    };
    static const uint8_t accepted[5] = {0x41, 0x5a, 0x30, 0x39, 0x5f};
    const lapisid_status audit = LAPISID_STATUS_AUDIT_REQUIRED;
    const uint32_t none = LAPISID_ACPI_INDEX_NONE;
    uint32_t i;
    uint32_t p;

    /* An entry that is not its record's address: the first table, the last
     * (a difference in the high dword only). */
    acpi_fixture();
    acpi_in.tables[1].physical_address ^= UINT64_C(0x1000);
    REQUIRE(acpi_fails(audit, LAPISID_ACPI_ENTRY_ADDRESS, 1) == 0);
    acpi_fixture();
    acpi_in.tables[6].physical_address ^= UINT64_C(1) << 40;
    REQUIRE(acpi_fails(audit, LAPISID_ACPI_ENTRY_ADDRESS, 6) == 0);
    /* The same in the XSDT's bytes, the record unchanged: the top byte
     * of the last entry (bit 63), the checksum made right. */
    acpi_fixture();
    acpi_test_byte(0, 83, 0x80);
    REQUIRE(acpi_fails(audit, LAPISID_ACPI_ENTRY_ADDRESS, 6) == 0);
    /* A table of 35 bytes whose Length and checksum agree (one of 36, the
     * header alone, passes); 44 bytes copied
     * of a Length of 40, and 40 of a Length of 44; a Length differing from
     * the record's in one high byte only (bytes 5, 6 and 7 made 1); the
     * checksum broken in the last byte. */
    acpi_fixture();
    acpi_header(acpi_test_table(3), "HPET", 35);
    acpi_in.tables[3].length = 35;
    REQUIRE(acpi_fails(audit, LAPISID_ACPI_TABLE_LENGTH, 3) == 0);
    acpi_fixture();
    acpi_header(acpi_test_table(5), "SSDT", 36);
    acpi_in.tables[5].length = 36;
    REQUIRE(acpi_passes(2, none, none) == 0);
    acpi_fixture();
    acpi_in.tables[3].length = 44;
    REQUIRE(acpi_fails(audit, LAPISID_ACPI_TABLE_LENGTH, 3) == 0);
    acpi_fixture();
    acpi_test_byte(3, 4, 44);
    REQUIRE(acpi_fails(audit, LAPISID_ACPI_TABLE_LENGTH, 3) == 0);
    for (i = 5; i < 8u; ++i) {
        acpi_fixture();
        acpi_test_byte(3, i, 1);
        REQUIRE(acpi_fails(audit, LAPISID_ACPI_TABLE_LENGTH, 3) == 0);
    }
    acpi_fixture();
    acpi_test_table(6)[39] = (uint8_t)(acpi_test_table(6)[39] ^ 1u);
    REQUIRE(acpi_fails(audit, LAPISID_ACPI_TABLE_CHECKSUM, 6) == 0);
    /* The order inside a table: the address before the length, the length
     * before the checksum, the checksum before the Signature. Tables in
     * XSDT order: a broken table 4 before a wrong address of table 5. */
    acpi_fixture();
    acpi_in.tables[3].physical_address ^= 1u;
    acpi_in.tables[3].length = 44;
    REQUIRE(acpi_fails(audit, LAPISID_ACPI_ENTRY_ADDRESS, 3) == 0);
    acpi_fixture();
    acpi_in.tables[3].length = 44;
    acpi_test_table(3)[39] = (uint8_t)(acpi_test_table(3)[39] ^ 1u);
    REQUIRE(acpi_fails(audit, LAPISID_ACPI_TABLE_LENGTH, 3) == 0);
    acpi_fixture();
    acpi_test_table(3)[0] = 0x61;
    REQUIRE(acpi_fails(audit, LAPISID_ACPI_TABLE_CHECKSUM, 3) == 0);
    acpi_fixture();
    acpi_test_table(4)[39] = (uint8_t)(acpi_test_table(4)[39] ^ 1u);
    acpi_in.tables[5].physical_address ^= 1u;
    REQUIRE(acpi_fails(audit, LAPISID_ACPI_TABLE_CHECKSUM, 4) == 0);

    /* Signature characters at each position of table 3 ("HPET"), the
     * checksum made right: outside 'A'..'Z', '0'..'9' and '_' by one, lower
     * case, 20h, 22h, 7Fh, 80h, FFh and 00h are refused; the bounds of each
     * range and '_' pass; '!' passes only as the last ("HPE!", as in
     * "ASF!", table 6). */
    for (p = 0; p < 4u; ++p) {
        for (i = 0; i < 13u; ++i) {
            acpi_fixture();
            acpi_test_byte(3, p, refused[i]);
            REQUIRE(acpi_fails(audit, LAPISID_ACPI_TABLE_SIGNATURE, 3) == 0);
        }
        for (i = 0; i < 5u; ++i) {
            acpi_fixture();
            acpi_test_byte(3, p, accepted[i]);
            REQUIRE(acpi_passes(2, none, none) == 0);
        }
        acpi_fixture();
        acpi_test_byte(3, p, 0x21);
        if (p == 3u)
            REQUIRE(acpi_passes(2, none, none) == 0);
        else
            REQUIRE(acpi_fails(audit, LAPISID_ACPI_TABLE_SIGNATURE, 3) == 0);
    }

    /* "FACS" and "S3PT", the tables without a checksum: refused by
     * Signature with the checksum right, broken, and with the record's
     * length not their Length; a 35-byte one is refused for its length
     * first. A Signature one byte off at any position passes. */
    for (i = 0; i < 2u; ++i) {
        const char *name = i == 0 ? "FACS" : "S3PT";
        char near[5];
        acpi_fixture();
        acpi_test_name(3, name);
        REQUIRE(acpi_fails(audit, LAPISID_ACPI_TABLE_SIGNATURE, 3) == 0);
        acpi_test_table(3)[39] = (uint8_t)(acpi_test_table(3)[39] ^ 1u);
        REQUIRE(acpi_fails(audit, LAPISID_ACPI_TABLE_SIGNATURE, 3) == 0);
        acpi_fixture();
        acpi_test_name(3, name);
        acpi_in.tables[3].length = 44;
        REQUIRE(acpi_fails(audit, LAPISID_ACPI_TABLE_SIGNATURE, 3) == 0);
        acpi_fixture();
        acpi_header(acpi_test_table(3), name, 35);
        acpi_in.tables[3].length = 35;
        REQUIRE(acpi_fails(audit, LAPISID_ACPI_TABLE_LENGTH, 3) == 0);
        for (p = 0; p < 4u; ++p) {
            memcpy(near, name, sizeof(near));
            near[p] = (char)(near[p] + 1);
            acpi_fixture();
            acpi_test_name(3, near);
            REQUIRE(acpi_passes(2, none, none) == 0);
        }
    }

    /* "APIC": a second one (table 5) is refused and named; none at all
     * (table 2 renamed "APIX") is MADT_MISSING; the MADT first and last. */
    acpi_fixture();
    acpi_test_name(5, "APIC");
    REQUIRE(acpi_fails(audit, LAPISID_ACPI_MADT_REPEATED, 5) == 0);
    acpi_fixture();
    acpi_test_name(2, "APIX");
    REQUIRE(acpi_fails(audit, LAPISID_ACPI_MADT_MISSING, none) == 0);
    acpi_test_name(1, "APIC");
    REQUIRE(acpi_passes(1, none, none) == 0);
    acpi_fixture();
    acpi_test_name(2, "FACP");
    acpi_test_name(6, "APIC");
    REQUIRE(acpi_passes(6, none, none) == 0);
    return 0;
}

static int test_acpi_snapshot_classes(void)
{
    static const char devices[8][5] = {
        "TPM2", "TCPA", "IVRS", "DMAR", "IORT", "RIMT", "IOVT", "VIOT"
    };
    static const char others[9][5] = {
        "DRTM", "ASPT", "SDEV", "CCEL", "WPBT", "DTPR", "KEYP", "TPM_", "IVRT"
    };
    const uint32_t none = LAPISID_ACPI_INDEX_NONE;
    char name[5];
    uint32_t i;
    uint32_t p;

    /* Each TPM interface table and IOMMU description as the first table
     * and as the last: its index, as tpm for "TPM2" and "TCPA", as iommu
     * for the others. The check refuses none of them; launch does (vmcb.h
     * step 10). */
    for (i = 0; i < 8u; ++i) {
        acpi_fixture();
        acpi_test_name(1, devices[i]);
        REQUIRE(acpi_passes(2, i < 2u ? 1u : none, i < 2u ? none : 1u) == 0);
        acpi_fixture();
        acpi_test_name(6, devices[i]);
        REQUIRE(acpi_passes(2, i < 2u ? 6u : none, i < 2u ? none : 6u) == 0);
    }
    /* Two of a class: the first is named. Both classes at once. */
    acpi_fixture();
    acpi_test_name(1, "TCPA");
    acpi_test_name(5, "TPM2");
    REQUIRE(acpi_passes(2, 1, none) == 0);
    acpi_fixture();
    acpi_test_name(3, "DMAR");
    acpi_test_name(6, "IVRS");
    REQUIRE(acpi_passes(2, none, 3) == 0);
    acpi_fixture();
    acpi_test_name(4, "TPM2");
    acpi_test_name(1, "IVRS");
    REQUIRE(acpi_passes(2, 4, 1) == 0);
    /* Near misses, each byte of each name made '_', and names that only
     * look alike: neither class. */
    for (i = 0; i < 8u; ++i) {
        for (p = 0; p < 4u; ++p) {
            memcpy(name, devices[i], sizeof(name));
            name[p] = '_';
            acpi_fixture();
            acpi_test_name(3, name);
            REQUIRE(acpi_passes(2, none, none) == 0);
        }
    }
    for (i = 0; i < 9u; ++i) {
        acpi_fixture();
        acpi_test_name(3, others[i]);
        REQUIRE(acpi_passes(2, none, none) == 0);
    }
    /* A device table and a later failure: the failure, and no inventory. */
    acpi_fixture();
    acpi_test_name(1, "TPM2");
    acpi_test_name(2, "APIX");
    REQUIRE(acpi_fails(LAPISID_STATUS_AUDIT_REQUIRED,
                       LAPISID_ACPI_MADT_MISSING, none) == 0);
    return 0;
}

/* A one-table snapshot laid out for the overlap checks: every input
 * between gaps of 16 bytes or more, so that a report or an inventory can
 * touch it at either end, or run 4 bytes into it, without reaching another
 * input. test_acpi_snapshot_overlaps requires the offsets. */
struct acpi_test_layout {
    uint8_t gap0[16];
    lapisid_acpi_snapshot snapshot;
    uint8_t gap1[16];
    uint8_t rsdp[36];
    uint8_t gap2[20];
    lapisid_acpi_table tables[2];
    uint8_t gap3[16];
    uint8_t xsdt[44];
    uint8_t gap4[16];
    uint8_t madt[44];
    uint8_t gap5[16];
};
/* An inventory between two reports, each touching it. */
struct acpi_test_frame {
    lapisid_acpi_report before;
    lapisid_acpi_inventory inventory;
    lapisid_acpi_report after;
};
static struct acpi_test_layout acpi_layout;
static struct acpi_test_layout acpi_layout_before;

static void acpi_layout_build(void)
{
    const uint64_t madt = acpi_test_pa(1);
    memset(&acpi_layout, 0x5a, sizeof(acpi_layout));
    acpi_header(acpi_layout.madt, "APIC", 44);
    acpi_xsdt_build(acpi_layout.xsdt, &madt, 1);
    acpi_rsdp_build(acpi_layout.rsdp, ACPI_TEST_XSDT_PA);
    acpi_layout.tables[0].bytes = acpi_layout.xsdt;
    acpi_layout.tables[0].physical_address = ACPI_TEST_XSDT_PA;
    acpi_layout.tables[0].length = 44;
    acpi_layout.tables[0].reserved = 0;
    acpi_layout.tables[1].bytes = acpi_layout.madt;
    acpi_layout.tables[1].physical_address = madt;
    acpi_layout.tables[1].length = 44;
    acpi_layout.tables[1].reserved = 0;
    acpi_layout.snapshot.rsdp = acpi_layout.rsdp;
    acpi_layout.snapshot.tables = acpi_layout.tables;
    acpi_layout.snapshot.rsdp_length = 36;
    acpi_layout.snapshot.table_count = 2;
}

static void *acpi_layout_at(size_t offset)
{
    return (void *)((uint8_t *)(void *)&acpi_layout + offset);
}

static int test_acpi_snapshot_overlaps(void)
{
    /* The inputs: the snapshot record, the RSDP, the table records, the
     * XSDT and the MADT. */
    static const uint32_t starts[5] = {16, 56, 112, 176, 236};
    static const uint32_t ends[5] = {40, 92, 160, 220, 280};
    const lapisid_status ok = LAPISID_STATUS_OK;
    const lapisid_status invalid = LAPISID_STATUS_INVALID_ARGUMENT;
    const uint32_t none = LAPISID_ACPI_INDEX_NONE;
    const lapisid_acpi_snapshot *const snapshot = &acpi_layout.snapshot;
    struct acpi_test_frame frame;
    struct acpi_test_frame frame_before;
    lapisid_acpi_inventory inventory;
    lapisid_acpi_report report;
    lapisid_acpi_report *placed;
    lapisid_acpi_inventory *put;
    uint32_t i;

    REQUIRE(offsetof(struct acpi_test_layout, snapshot) == 16u &&
            offsetof(struct acpi_test_layout, rsdp) == 56u &&
            offsetof(struct acpi_test_layout, tables) == 112u &&
            offsetof(struct acpi_test_layout, xsdt) == 176u &&
            offsetof(struct acpi_test_layout, madt) == 236u &&
            offsetof(struct acpi_test_layout, gap5) == 280u &&
            offsetof(struct acpi_test_frame, inventory) == 8u &&
            offsetof(struct acpi_test_frame, after) == 20u);
    acpi_layout_build();
    REQUIRE(lapisid_acpi_snapshot_check(snapshot, &inventory, &report) == ok);
    REQUIRE(report.reason == LAPISID_ACPI_OK && report.table == none &&
            inventory.madt == 1u && inventory.tpm == none &&
            inventory.iommu == none);

    /* A report running 4 bytes into each input, from before and from
     * after: INVALID_ARGUMENT, and nothing written. Touching it at either
     * end: OK, the report written. */
    for (i = 0; i < 5u; ++i) {
        memcpy(&acpi_layout_before, &acpi_layout, sizeof(acpi_layout));
        REQUIRE(lapisid_acpi_snapshot_check(snapshot, &inventory,
                (lapisid_acpi_report *)acpi_layout_at(starts[i] - 4u)) ==
                invalid);
        REQUIRE(lapisid_acpi_snapshot_check(snapshot, &inventory,
                (lapisid_acpi_report *)acpi_layout_at(ends[i] - 4u)) ==
                invalid);
        REQUIRE(memcmp(&acpi_layout_before, &acpi_layout,
                       sizeof(acpi_layout)) == 0);
        placed = (lapisid_acpi_report *)acpi_layout_at(starts[i] - 8u);
        REQUIRE(lapisid_acpi_snapshot_check(snapshot, &inventory, placed) ==
                ok);
        REQUIRE(placed->reason == LAPISID_ACPI_OK && placed->table == none);
        placed = (lapisid_acpi_report *)acpi_layout_at(ends[i]);
        REQUIRE(lapisid_acpi_snapshot_check(snapshot, &inventory, placed) ==
                ok);
        REQUIRE(placed->reason == LAPISID_ACPI_OK && placed->table == none);
        acpi_layout_build();
    }
    /* An inventory running 4 bytes into each input, from before and from
     * after: INVALID_ARGUMENT, the report says so, and nothing is written.
     * Touching it at either end: OK, the inventory written. */
    for (i = 0; i < 5u; ++i) {
        memcpy(&acpi_layout_before, &acpi_layout, sizeof(acpi_layout));
        report.reason = (lapisid_acpi_reason)99;
        report.table = 0;
        REQUIRE(lapisid_acpi_snapshot_check(snapshot,
                (lapisid_acpi_inventory *)acpi_layout_at(starts[i] - 8u),
                &report) == invalid);
        REQUIRE(report.reason == LAPISID_ACPI_INVALID_ARGUMENT &&
                report.table == none);
        REQUIRE(lapisid_acpi_snapshot_check(snapshot,
                (lapisid_acpi_inventory *)acpi_layout_at(ends[i] - 4u),
                (lapisid_acpi_report *)0) == invalid);
        REQUIRE(memcmp(&acpi_layout_before, &acpi_layout,
                       sizeof(acpi_layout)) == 0);
        put = (lapisid_acpi_inventory *)acpi_layout_at(starts[i] - 12u);
        REQUIRE(lapisid_acpi_snapshot_check(snapshot, put, &report) == ok);
        REQUIRE(put->madt == 1u && put->tpm == none && put->iommu == none);
        put = (lapisid_acpi_inventory *)acpi_layout_at(ends[i]);
        REQUIRE(lapisid_acpi_snapshot_check(snapshot, put, &report) == ok);
        REQUIRE(put->madt == 1u && put->tpm == none && put->iommu == none);
        acpi_layout_build();
    }
    /* The RSDP counted by rsdp_length and a table by its record's length:
     * one byte more makes a report touching either overlap it. */
    memcpy(&acpi_layout_before, &acpi_layout, sizeof(acpi_layout));
    acpi_layout.snapshot.rsdp_length = 37;
    memcpy(&acpi_layout_before, &acpi_layout, sizeof(acpi_layout));
    REQUIRE(lapisid_acpi_snapshot_check(snapshot, &inventory,
            (lapisid_acpi_report *)acpi_layout_at(92)) == invalid);
    REQUIRE(memcmp(&acpi_layout_before, &acpi_layout,
                   sizeof(acpi_layout)) == 0);
    acpi_layout_build();
    acpi_layout.tables[1].length = 45;
    memcpy(&acpi_layout_before, &acpi_layout, sizeof(acpi_layout));
    REQUIRE(lapisid_acpi_snapshot_check(snapshot, &inventory,
            (lapisid_acpi_report *)acpi_layout_at(280)) == invalid);
    REQUIRE(memcmp(&acpi_layout_before, &acpi_layout,
                   sizeof(acpi_layout)) == 0);
    acpi_layout_build();
    /* The report and the inventory: running into it from before and from
     * after, INVALID_ARGUMENT with neither written; touching it, OK. */
    memset(&frame, 0x5a, sizeof(frame));
    memcpy(&frame_before, &frame, sizeof(frame));
    REQUIRE(lapisid_acpi_snapshot_check(snapshot, &frame.inventory,
            (lapisid_acpi_report *)(void *)((uint8_t *)(void *)&frame + 4)) ==
            invalid);
    REQUIRE(lapisid_acpi_snapshot_check(snapshot, &frame.inventory,
            (lapisid_acpi_report *)(void *)((uint8_t *)(void *)&frame + 16)) ==
            invalid);
    REQUIRE(memcmp(&frame, &frame_before, sizeof(frame)) == 0);
    REQUIRE(lapisid_acpi_snapshot_check(snapshot, &frame.inventory,
            &frame.before) == ok);
    REQUIRE(frame.before.reason == LAPISID_ACPI_OK &&
            frame.inventory.madt == 1u);
    REQUIRE(lapisid_acpi_snapshot_check(snapshot, &frame.inventory,
            &frame.after) == ok);
    REQUIRE(frame.after.reason == LAPISID_ACPI_OK);
    /* The table records counted in whole records past the bound too: a
     * report in record 257 of a count of 300 is refused without a write. */
    acpi_fixture();
    acpi_in.snapshot.table_count = 300;
    memcpy(&acpi_in_before, &acpi_in, sizeof(acpi_in));
    REQUIRE(lapisid_acpi_snapshot_check(&acpi_in.snapshot, &inventory,
            (lapisid_acpi_report *)(void *)&acpi_in.tables[257]) == invalid);
    REQUIRE(memcmp(&acpi_in_before, &acpi_in, sizeof(acpi_in)) == 0);
    /* The bytes of at most LAPISID_ACPI_TABLE_MAX + 1 records are read,
     * however large the count. With a count of UINT32_MAX (the array
     * holds 258 records), a report in the bytes of record 256 is refused
     * without a write, and one in the bytes of record 257, which are not
     * read, gets the refusal of the count. The report lies before the
     * records, in the one slot no record of the fixture names, and in no
     * other input. */
    placed = (lapisid_acpi_report *)(void *)acpi_in.named.bytes[7];
    for (i = 256; i < 258u; ++i) {
        acpi_fixture();
        acpi_in.tables[i].bytes = acpi_in.named.bytes[7];
        acpi_in.tables[i].length = 8;
        acpi_in.snapshot.table_count = UINT32_MAX;
        memset(acpi_in.named.bytes[7], 0x5a, sizeof(report));
        memcpy(&acpi_in_before, &acpi_in, sizeof(acpi_in));
        REQUIRE(lapisid_acpi_snapshot_check(&acpi_in.snapshot, &inventory,
                placed) == invalid);
        if (i == 256u) {
            REQUIRE(memcmp(&acpi_in_before, &acpi_in, sizeof(acpi_in)) ==
                    0);
        } else {
            memcpy(&report, acpi_in.named.bytes[7], sizeof(report));
            REQUIRE(report.reason == LAPISID_ACPI_INVALID_ARGUMENT &&
                    report.table == none);
        }
    }
    return 0;
}

static int test_acpi_snapshot(void)
{
    REQUIRE(test_acpi_snapshot_fixture() == 0);
    REQUIRE(test_acpi_snapshot_arguments() == 0);
    REQUIRE(test_acpi_snapshot_rsdp() == 0);
    REQUIRE(test_acpi_snapshot_xsdt() == 0);
    REQUIRE(test_acpi_snapshot_tables() == 0);
    REQUIRE(test_acpi_snapshot_classes() == 0);
    REQUIRE(test_acpi_snapshot_overlaps() == 0);
    return 0;
}

/* VMCB control area. Offsets and values are literals from APM Vol. 2
 * rev. 3.46 Tables B-1, B-2 and 15-9, not the vmcb.h macros, so a wrong
 * macro fails here. Physical addresses are synthetic. */
static lapisid_vmcb vmcb_page;
static uint8_t vmcb_image[LAPISID_VMCB_SIZE];

static void vmcb_store(uint8_t *bytes, uint32_t offset, uint64_t value,
                       uint32_t size)
{
    uint32_t i;
    for (i = 0; i < size; ++i)
        bytes[offset + i] = (uint8_t)(value >> (8u * i));
}

static void vmcb_test_layout(lapisid_vmcb_control_layout *layout)
{
    memset(layout, 0, sizeof(*layout));
    layout->vmcb_pa = UINT64_C(0x0000000000100000);
    layout->msrpm_pa = UINT64_C(0x00008a5b3c7d2000);
    layout->iopm_pa = UINT64_C(0x0000123456789000);
    layout->nested_cr3_pa = UINT64_C(0x00007edcba987000);
    layout->guest_asid = UINT32_C(0x7ffe);
}

/* The image lapisid_vmcb_initialize_control must write. */
static void vmcb_expected_image(const lapisid_vmcb_control_layout *layout,
                                uint8_t tlb_control)
{
    memset(vmcb_image, 0, sizeof(vmcb_image));
    /* 00Ch: INIT (3), CPUID (18), INVD (22), INVLPGA (26), IOIO_PROT (27,
     * the owner's option A of docs/18 section 8.8), MSR_PROT (28),
     * SHUTDOWN (31). */
    vmcb_store(vmcb_image, 0x00c, UINT64_C(0x9C440008), 4);
    /* 010h: VMRUN, VMMCALL, VMLOAD, VMSAVE, STGI, CLGI, SKINIT (bits 0..6). */
    vmcb_store(vmcb_image, 0x010, UINT64_C(0x7f), 4);
    vmcb_store(vmcb_image, 0x040, layout->iopm_pa, 8);
    vmcb_store(vmcb_image, 0x048, layout->msrpm_pa, 8);
    vmcb_store(vmcb_image, 0x058, layout->guest_asid, 4);
    vmcb_image[0x05c] = tlb_control;
    vmcb_image[0x090] = 0x01; /* NP_ENABLE */
    vmcb_store(vmcb_image, 0x0b0, layout->nested_cr3_pa, 8);
}

/* Requires the given status and no write to the page. */
static int vmcb_initialize_fails(const lapisid_svm_capability *capability,
                                 const lapisid_vmcb_control_layout *layout,
                                 lapisid_status status)
{
    uint32_t i;
    memset(&vmcb_page, 0x5a, sizeof(vmcb_page));
    REQUIRE(lapisid_vmcb_initialize_control(capability, layout, &vmcb_page) == status);
    for (i = 0; i < LAPISID_VMCB_SIZE; ++i)
        REQUIRE(vmcb_page.bytes[i] == 0x5a);
    return 0;
}

/* Requires the exact image from a junk-filled page, then a clean check. */
static int vmcb_initialize_passes(const lapisid_svm_capability *capability,
                                  const lapisid_vmcb_control_layout *layout,
                                  uint8_t tlb_control)
{
    memset(&vmcb_page, 0xa5, sizeof(vmcb_page));
    REQUIRE(lapisid_vmcb_initialize_control(capability, layout, &vmcb_page) == LAPISID_STATUS_OK);
    vmcb_expected_image(layout, tlb_control);
    REQUIRE(memcmp(vmcb_page.bytes, vmcb_image, sizeof(vmcb_image)) == 0);
    REQUIRE(lapisid_vmcb_check_control(capability, layout, &vmcb_page) == LAPISID_STATUS_OK);
    REQUIRE(memcmp(vmcb_page.bytes, vmcb_image, sizeof(vmcb_image)) == 0);
    return 0;
}

/* Requires both functions to reject the layout, without a write. */
static int vmcb_layout_rejected(const lapisid_svm_capability *capability,
                                const lapisid_vmcb_control_layout *layout)
{
    REQUIRE(vmcb_initialize_fails(capability, layout, LAPISID_STATUS_INVALID_ARGUMENT) == 0);
    REQUIRE(lapisid_vmcb_check_control(capability, layout, &vmcb_page) == LAPISID_STATUS_INVALID_ARGUMENT);
    return 0;
}

/* Requires both functions to refuse a capability the gate could not have
 * returned: UNSUPPORTED, before the layout is judged, with no write. */
static int vmcb_capability_rejected(const lapisid_svm_capability *capability,
                                    const lapisid_vmcb_control_layout *layout)
{
    REQUIRE(vmcb_initialize_fails(capability, layout, LAPISID_STATUS_UNSUPPORTED) == 0);
    REQUIRE(lapisid_vmcb_check_control(capability, layout, &vmcb_page) == LAPISID_STATUS_UNSUPPORTED);
    REQUIRE(lapisid_svm_capability_check(capability) == LAPISID_STATUS_UNSUPPORTED);
    return 0;
}

/* Two capabilities from the gate, as at boot: the lab model with
 * FlushByAsid (first flush 03h), and the same without it (01h). */
static int vmcb_test_capabilities(lapisid_svm_capability *capability,
                                  lapisid_svm_capability *legacy)
{
    uint32_t i;
    svm_test_profile();
    svm_test_captures(16);
    REQUIRE(svm_gate_passes(16, capability) == 0);
    REQUIRE(capability->npt_change_tlb_control == 0x03);
    REQUIRE(capability->effective_physical_address_bits == 48);
    REQUIRE(capability->asid_count == 0x8000);
    for (i = 0; i < 16; ++i)
        svm_captures[i].svm_leaf.edx &= ~LAPISID_SVM_EDX_FLUSH_BY_ASID;
    REQUIRE(svm_gate_passes(16, legacy) == 0);
    REQUIRE(legacy->npt_change_tlb_control == 0x01);
    REQUIRE(lapisid_svm_capability_check(capability) == LAPISID_STATUS_OK &&
            lapisid_svm_capability_check(legacy) == LAPISID_STATUS_OK);
    REQUIRE(lapisid_svm_capability_check((const lapisid_svm_capability *)0) ==
            LAPISID_STATUS_INVALID_ARGUMENT);
    return 0;
}

static int test_vmcb_control_initialize(void)
{
    static union {
        lapisid_vmcb vmcb;
        lapisid_vmcb_control_layout layout;
    } layout_alias;
    static union {
        lapisid_vmcb vmcb;
        lapisid_svm_capability capability;
    } capability_alias;
    static const uint64_t sizes[4] = {0x1000, 0x2000, 0x3000, 0x1000};
    static const uint64_t misalignments[3] = {0x8, 0x800, 0xfff};
    const uint64_t limit = UINT64_C(1) << 48;
    const uint64_t sme_limit = UINT64_C(1) << 43;
    lapisid_svm_capability capability;
    lapisid_svm_capability legacy;
    lapisid_svm_capability sme;
    lapisid_svm_capability bad;
    lapisid_vmcb_control_layout layout;
    lapisid_vmcb_control_layout edge;
    uint64_t *const fields[4] = {
        &edge.vmcb_pa, &edge.msrpm_pa, &edge.iopm_pa, &edge.nested_cr3_pa
    };
    uint32_t i;
    uint32_t j;

    REQUIRE(vmcb_test_capabilities(&capability, &legacy) == 0);
    svm_test_captures(16);
    for (i = 0; i < 16; ++i)
        svm_captures[i].syscfg = LAPISID_SYSCFG_MEM_ENCRYPTION_MODE_EN;
    REQUIRE(svm_gate_passes(16, &sme) == 0);
    REQUIRE(sme.effective_physical_address_bits == 43);

    /* Table B-2 state-save offsets, absolute (400h + table offset). */
    REQUIRE(sizeof(lapisid_vmcb) == 4096 && LAPISID_VMCB_SIZE == 4096);
    REQUIRE(LAPISID_VMCB_SAVE_ES == 0x400 && LAPISID_VMCB_SAVE_CS == 0x410 &&
            LAPISID_VMCB_SAVE_SS == 0x420 && LAPISID_VMCB_SAVE_DS == 0x430 &&
            LAPISID_VMCB_SAVE_FS == 0x440 && LAPISID_VMCB_SAVE_GS == 0x450);
    REQUIRE(LAPISID_VMCB_SAVE_GDTR == 0x460 && LAPISID_VMCB_SAVE_LDTR == 0x470 &&
            LAPISID_VMCB_SAVE_IDTR == 0x480 && LAPISID_VMCB_SAVE_TR == 0x490 &&
            LAPISID_VMCB_SAVE_CPL == 0x4cb && LAPISID_VMCB_SAVE_EFER == 0x4d0);
    REQUIRE(LAPISID_VMCB_SAVE_CR4 == 0x548 && LAPISID_VMCB_SAVE_CR3 == 0x550 &&
            LAPISID_VMCB_SAVE_CR0 == 0x558 && LAPISID_VMCB_SAVE_DR7 == 0x560 &&
            LAPISID_VMCB_SAVE_DR6 == 0x568 && LAPISID_VMCB_SAVE_RFLAGS == 0x570 &&
            LAPISID_VMCB_SAVE_RIP == 0x578 && LAPISID_VMCB_SAVE_RSP == 0x5d8 &&
            LAPISID_VMCB_SAVE_RAX == 0x5f8);
    REQUIRE(LAPISID_VMCB_SAVE_STAR == 0x600 && LAPISID_VMCB_SAVE_LSTAR == 0x608 &&
            LAPISID_VMCB_SAVE_CSTAR == 0x610 && LAPISID_VMCB_SAVE_SFMASK == 0x618 &&
            LAPISID_VMCB_SAVE_KERNEL_GS_BASE == 0x620 &&
            LAPISID_VMCB_SAVE_SYSENTER_CS == 0x628 &&
            LAPISID_VMCB_SAVE_SYSENTER_ESP == 0x630 &&
            LAPISID_VMCB_SAVE_SYSENTER_EIP == 0x638);
    REQUIRE(LAPISID_VMCB_SAVE_CR2 == 0x640 && LAPISID_VMCB_SAVE_G_PAT == 0x668 &&
            LAPISID_VMCB_SAVE_DBGCTL == 0x670 && LAPISID_VMCB_SAVE_SPEC_CTRL == 0x6e0);
    /* Table B-1 control-area offsets, intercept bits and field masks. */
    REQUIRE(_Alignof(lapisid_vmcb) == 4096);
    REQUIRE(LAPISID_VMCB_CONTROL_SIZE == 0x400 && LAPISID_VMCB_STATE_SAVE == 0x400 &&
            LAPISID_VMCB_CR_INTERCEPTS == 0x000 && LAPISID_VMCB_DR_INTERCEPTS == 0x004 &&
            LAPISID_VMCB_EXCEPTION_INTERCEPTS == 0x008 &&
            LAPISID_VMCB_INTERCEPT_VECTOR3 == 0x00c &&
            LAPISID_VMCB_INTERCEPT_VECTOR4 == 0x010 &&
            LAPISID_VMCB_INTERCEPT_VECTOR5 == 0x014 &&
            LAPISID_VMCB_PAUSE_FILTER_THRESHOLD == 0x03c &&
            LAPISID_VMCB_PAUSE_FILTER_COUNT == 0x03e);
    REQUIRE(LAPISID_VMCB_IOPM_BASE_PA == 0x040 && LAPISID_VMCB_MSRPM_BASE_PA == 0x048 &&
            LAPISID_VMCB_TSC_OFFSET == 0x050 && LAPISID_VMCB_GUEST_ASID == 0x058 &&
            LAPISID_VMCB_TLB_CONTROL == 0x05c && LAPISID_VMCB_VIRTUAL_INTERRUPT == 0x060 &&
            LAPISID_VMCB_INTERRUPT_SHADOW == 0x068 && LAPISID_VMCB_EXITCODE == 0x070 &&
            LAPISID_VMCB_EXITINFO1 == 0x078 && LAPISID_VMCB_EXITINFO2 == 0x080 &&
            LAPISID_VMCB_EXITINTINFO == 0x088);
    REQUIRE(LAPISID_VMCB_NESTED_CONTROL == 0x090 && LAPISID_VMCB_EVENTINJ == 0x0a8 &&
            LAPISID_VMCB_N_CR3 == 0x0b0 && LAPISID_VMCB_VIRTUALIZATION_EXT == 0x0b8 &&
            LAPISID_VMCB_CLEAN_BITS == 0x0c0 && LAPISID_VMCB_NRIP == 0x0c8 &&
            LAPISID_VMCB_GUEST_INSTRUCTION == 0x0d0 &&
            LAPISID_VMCB_HOST_RESERVED == 0x3e0);
    REQUIRE(LAPISID_VMCB_V3_INIT == UINT32_C(0x00000008) &&
            LAPISID_VMCB_V3_CPUID == UINT32_C(0x00040000) &&
            LAPISID_VMCB_V3_INVD == UINT32_C(0x00400000) &&
            LAPISID_VMCB_V3_INVLPGA == UINT32_C(0x04000000) &&
            LAPISID_VMCB_V3_IOIO_PROT == UINT32_C(0x08000000) &&
            LAPISID_VMCB_V3_MSR_PROT == UINT32_C(0x10000000) &&
            LAPISID_VMCB_V3_SHUTDOWN == UINT32_C(0x80000000) &&
            LAPISID_VMCB_V4_VMRUN == UINT32_C(0x00000001) &&
            LAPISID_VMCB_V4_SVM_INSTRUCTIONS == UINT32_C(0x0000007f));
    REQUIRE(LAPISID_VMCB_INTERRUPT_STATE_MASK == UINT64_C(0x3) &&
            LAPISID_VMCB_NP_ENABLE == UINT64_C(0x1) &&
            LAPISID_VMCB_V_TPR_MASK == UINT64_C(0xf) &&
            LAPISID_SVM_TLB_CONTROL_NONE == 0x00 &&
            LAPISID_SVM_TLB_CONTROL_FLUSH_GUEST_NON_GLOBAL == 0x07 &&
            LAPISID_SVM_MSRPM_SIZE == UINT64_C(0x2000) &&
            LAPISID_SVM_IOPM_SIZE == UINT64_C(0x3000));
    REQUIRE(LAPISID_SVM_EVENTINJ_GP0 == UINT64_C(0x0000000080000b0d) &&
            LAPISID_SVM_EVENTINJ_GP0_REAL_MODE == UINT64_C(0x000000008000030d) &&
            LAPISID_SVM_EVENTINJ_DB == UINT64_C(0x0000000080000301));

    /* Exact image; the first flush is 03h with FlushByAsid and 01h, which
     * Table 15-9 reserves for legacy hardware, only without it. */
    vmcb_test_layout(&layout);
    REQUIRE(vmcb_initialize_passes(&capability, &layout, 0x03) == 0);
    REQUIRE(vmcb_initialize_passes(&legacy, &layout, 0x01) == 0);

    /* NULL arguments. */
    REQUIRE(vmcb_initialize_fails((const lapisid_svm_capability *)0, &layout,
                                  LAPISID_STATUS_INVALID_ARGUMENT) == 0);
    REQUIRE(vmcb_initialize_fails(&capability, (const lapisid_vmcb_control_layout *)0,
                                  LAPISID_STATUS_INVALID_ARGUMENT) == 0);
    REQUIRE(lapisid_vmcb_initialize_control(&capability, &layout, (lapisid_vmcb *)0) ==
            LAPISID_STATUS_INVALID_ARGUMENT);

    /* A capability the gate could not produce is UNSUPPORTED, and is
     * checked before the layout. */
    bad = capability; bad.logical_processor_count = 0;
    REQUIRE(vmcb_initialize_fails(&bad, &layout, LAPISID_STATUS_UNSUPPORTED) == 0);
    bad = capability; bad.asid_count = 1;
    REQUIRE(vmcb_initialize_fails(&bad, &layout, LAPISID_STATUS_UNSUPPORTED) == 0);
    bad = capability; bad.svm_feature_edx &= ~LAPISID_SVM_EDX_NP;
    REQUIRE(vmcb_initialize_fails(&bad, &layout, LAPISID_STATUS_UNSUPPORTED) == 0);
    bad = capability; bad.effective_physical_address_bits = 0;
    REQUIRE(vmcb_initialize_fails(&bad, &layout, LAPISID_STATUS_UNSUPPORTED) == 0);
    bad = capability; bad.effective_physical_address_bits = 49;
    REQUIRE(vmcb_initialize_fails(&bad, &layout, LAPISID_STATUS_UNSUPPORTED) == 0);
    bad = capability; bad.physical_address_bits = 53;
    REQUIRE(vmcb_initialize_fails(&bad, &layout, LAPISID_STATUS_UNSUPPORTED) == 0);
    bad = capability; bad.npt_change_tlb_control = 0x01;
    REQUIRE(vmcb_initialize_fails(&bad, &layout, LAPISID_STATUS_UNSUPPORTED) == 0);
    bad = capability; bad.npt_change_tlb_control = 0x07;
    REQUIRE(vmcb_initialize_fails(&bad, &layout, LAPISID_STATUS_UNSUPPORTED) == 0);
    bad = capability; bad.npt_change_tlb_control = 0x00;
    REQUIRE(vmcb_initialize_fails(&bad, &layout, LAPISID_STATUS_UNSUPPORTED) == 0);
    bad = legacy; bad.npt_change_tlb_control = 0x03;
    REQUIRE(vmcb_initialize_fails(&bad, &layout, LAPISID_STATUS_UNSUPPORTED) == 0);
    edge = layout; edge.guest_asid = 0;
    bad = capability; bad.asid_count = 1;
    REQUIRE(vmcb_initialize_fails(&bad, &edge, LAPISID_STATUS_UNSUPPORTED) == 0);
    /* NASID 2 leaves exactly guest ASID 1 (ASID 0 is the host). */
    bad = capability; bad.asid_count = 2;
    edge = layout; edge.guest_asid = 1;
    REQUIRE(vmcb_initialize_passes(&bad, &edge, 0x03) == 0);
    edge.guest_asid = 2;
    REQUIRE(vmcb_layout_rejected(&bad, &edge) == 0);
    edge = layout; edge.guest_asid = 0;
    REQUIRE(vmcb_layout_rejected(&capability, &edge) == 0);
    edge.guest_asid = 0x8000;
    REQUIRE(vmcb_layout_rejected(&capability, &edge) == 0);
    edge.guest_asid = UINT32_C(0xffffffff);
    REQUIRE(vmcb_layout_rejected(&capability, &edge) == 0);
    edge.guest_asid = 0x7fff;
    REQUIRE(vmcb_initialize_passes(&capability, &edge, 0x03) == 0);
    /* 058h holds a 32-bit ASID: with NASID above 64K, the upper bytes are
     * written as well. */
    bad = capability; bad.asid_count = UINT32_C(0x01000000);
    edge = layout; edge.guest_asid = UINT32_C(0x00abcdef);
    REQUIRE(vmcb_initialize_passes(&bad, &edge, 0x03) == 0);

    /* Each range: nonzero, 4-KByte aligned, and its last byte below 2^48. */
    for (i = 0; i < 4; ++i) {
        edge = layout; *fields[i] = 0;
        REQUIRE(vmcb_layout_rejected(&capability, &edge) == 0);
        for (j = 0; j < 3; ++j) {
            edge = layout; *fields[i] += misalignments[j];
            REQUIRE(vmcb_layout_rejected(&capability, &edge) == 0);
        }
        edge = layout; *fields[i] = limit - sizes[i];
        REQUIRE(vmcb_initialize_passes(&capability, &edge, 0x03) == 0);
        edge = layout; *fields[i] = limit - sizes[i] + 0x1000;
        REQUIRE(vmcb_layout_rejected(&capability, &edge) == 0);
        edge = layout; *fields[i] = UINT64_C(0xfffffffffffff000);
        REQUIRE(vmcb_layout_rejected(&capability, &edge) == 0);
    }

    /* With SME the usable width is 48 - 5 = 43 bits (section 7.10.1). */
    edge.vmcb_pa = 0x100000;
    edge.msrpm_pa = 0x200000;
    edge.iopm_pa = 0x300000;
    edge.nested_cr3_pa = sme_limit - 0x1000;
    edge.guest_asid = 1;
    REQUIRE(vmcb_initialize_passes(&sme, &edge, 0x03) == 0);
    edge.nested_cr3_pa = sme_limit;
    REQUIRE(vmcb_layout_rejected(&sme, &edge) == 0);
    REQUIRE(vmcb_initialize_passes(&capability, &edge, 0x03) == 0);
    REQUIRE(vmcb_layout_rejected(&sme, &layout) == 0);

    /* Only a capability the gate could return is used: each invariant on
     * its own, against a layout below 2^43 that every passing capability
     * here accepts. */
    edge.nested_cr3_pa = sme_limit - 0x1000;
    bad = capability; bad.logical_processor_count = LAPISID_LP_MAX_COUNT + 1u;
    REQUIRE(vmcb_capability_rejected(&bad, &edge) == 0);
    bad.logical_processor_count = LAPISID_LP_MAX_COUNT;
    REQUIRE(vmcb_initialize_passes(&bad, &edge, 0x03) == 0);
    bad = capability; bad.svm_revision = 0x100;
    REQUIRE(vmcb_capability_rejected(&bad, &edge) == 0);
    bad.svm_revision = 0xff;
    REQUIRE(vmcb_initialize_passes(&bad, &edge, 0x03) == 0);
    bad = capability; bad.svm_feature_edx &= ~LAPISID_SVM_EDX_NRIPS;
    REQUIRE(vmcb_capability_rejected(&bad, &edge) == 0);
    bad = capability; bad.guest_physical_address_bits = 0;
    REQUIRE(vmcb_capability_rejected(&bad, &edge) == 0);
    bad.guest_physical_address_bits = 53;
    REQUIRE(vmcb_capability_rejected(&bad, &edge) == 0);
    bad.guest_physical_address_bits = 52;
    REQUIRE(vmcb_initialize_passes(&bad, &edge, 0x03) == 0);
    bad = capability;
    bad.physical_address_bits = 53; bad.effective_physical_address_bits = 53;
    REQUIRE(vmcb_capability_rejected(&bad, &edge) == 0);
    bad.physical_address_bits = 52; bad.effective_physical_address_bits = 52;
    REQUIRE(vmcb_initialize_passes(&bad, &edge, 0x03) == 0);
    bad.physical_address_bits = 0; bad.effective_physical_address_bits = 0;
    REQUIRE(vmcb_capability_rejected(&bad, &edge) == 0);
    /* Without memory encryption the width is whole and there is no C-bit. */
    bad = capability; bad.effective_physical_address_bits = 47;
    REQUIRE(vmcb_capability_rejected(&bad, &edge) == 0);
    bad = capability; bad.c_bit_position = 51;
    REQUIRE(vmcb_capability_rejected(&bad, &edge) == 0);
    /* With it: the flag is 1, at most five bits are taken, and the C-bit
     * lies at or above the effective width and below bit 52. */
    bad = sme; bad.memory_encryption_enabled = 2;
    REQUIRE(vmcb_capability_rejected(&bad, &edge) == 0);
    bad = sme; bad.effective_physical_address_bits = 42;
    REQUIRE(vmcb_capability_rejected(&bad, &edge) == 0);
    bad = sme; bad.c_bit_position = 42;
    REQUIRE(vmcb_capability_rejected(&bad, &edge) == 0);
    bad.c_bit_position = 43;
    REQUIRE(vmcb_initialize_passes(&bad, &edge, 0x03) == 0);
    bad.c_bit_position = 52;
    REQUIRE(vmcb_capability_rejected(&bad, &edge) == 0);
    bad.c_bit_position = 0;
    REQUIRE(vmcb_capability_rejected(&bad, &edge) == 0);
    bad = sme; bad.effective_physical_address_bits = 48; bad.c_bit_position = 48;
    REQUIRE(vmcb_initialize_passes(&bad, &edge, 0x03) == 0);

    /* Ranges must be disjoint; adjacent ranges are fine. */
    edge = layout; edge.msrpm_pa = layout.vmcb_pa - 0x1000;
    REQUIRE(vmcb_layout_rejected(&capability, &edge) == 0);
    edge.msrpm_pa = layout.vmcb_pa - 0x2000;
    REQUIRE(vmcb_initialize_passes(&capability, &edge, 0x03) == 0);
    edge = layout; edge.iopm_pa = layout.vmcb_pa - 0x2000;
    REQUIRE(vmcb_layout_rejected(&capability, &edge) == 0);
    edge.iopm_pa = layout.vmcb_pa - 0x3000;
    REQUIRE(vmcb_initialize_passes(&capability, &edge, 0x03) == 0);
    edge = layout; edge.nested_cr3_pa = layout.vmcb_pa;
    REQUIRE(vmcb_layout_rejected(&capability, &edge) == 0);
    edge.nested_cr3_pa = layout.vmcb_pa + 0x1000;
    REQUIRE(vmcb_initialize_passes(&capability, &edge, 0x03) == 0);
    edge = layout; edge.iopm_pa = layout.msrpm_pa + 0x1000;
    REQUIRE(vmcb_layout_rejected(&capability, &edge) == 0);
    edge.iopm_pa = layout.msrpm_pa + 0x2000;
    REQUIRE(vmcb_initialize_passes(&capability, &edge, 0x03) == 0);
    edge = layout; edge.msrpm_pa = layout.iopm_pa + 0x2000;
    REQUIRE(vmcb_layout_rejected(&capability, &edge) == 0);
    edge.msrpm_pa = layout.iopm_pa + 0x3000;
    REQUIRE(vmcb_initialize_passes(&capability, &edge, 0x03) == 0);
    edge = layout; edge.nested_cr3_pa = layout.iopm_pa + 0x2000;
    REQUIRE(vmcb_layout_rejected(&capability, &edge) == 0);
    edge.nested_cr3_pa = layout.iopm_pa + 0x3000;
    REQUIRE(vmcb_initialize_passes(&capability, &edge, 0x03) == 0);
    edge = layout; edge.nested_cr3_pa = layout.msrpm_pa + 0x1000;
    REQUIRE(vmcb_layout_rejected(&capability, &edge) == 0);
    edge.nested_cr3_pa = layout.msrpm_pa + 0x2000;
    REQUIRE(vmcb_initialize_passes(&capability, &edge, 0x03) == 0);
    edge = layout; edge.vmcb_pa = layout.nested_cr3_pa;
    REQUIRE(vmcb_layout_rejected(&capability, &edge) == 0);

    /* Inputs may lie inside the page being written: both are read first. */
    memset(&layout_alias, 0xa5, sizeof(layout_alias));
    layout_alias.layout = layout;
    REQUIRE(lapisid_vmcb_initialize_control(&capability, &layout_alias.layout,
            &layout_alias.vmcb) == LAPISID_STATUS_OK);
    vmcb_expected_image(&layout, 0x03);
    REQUIRE(memcmp(layout_alias.vmcb.bytes, vmcb_image, sizeof(vmcb_image)) == 0);
    memset(&capability_alias, 0xa5, sizeof(capability_alias));
    capability_alias.capability = capability;
    REQUIRE(lapisid_vmcb_initialize_control(&capability_alias.capability, &layout,
            &capability_alias.vmcb) == LAPISID_STATUS_OK);
    REQUIRE(memcmp(capability_alias.vmcb.bytes, vmcb_image, sizeof(vmcb_image)) == 0);
    return 0;
}

/* What may change after initialization: the processor writes 070h..08Fh,
 * 0C8h..0DFh and the guest interrupt state in bits 1:0 of 068h (bits 63:2
 * are SBZ), 3E0h..3FFh belongs to the host, V_TPR is bits 3:0 of 060h, and
 * TLB_CONTROL may hold any defined encoding the capability supports. The
 * state-save area is not examined. */
static int vmcb_bit_may_change(uint32_t offset, uint32_t bit,
                               uint8_t tlb_control, int flush_by_asid)
{
    uint8_t changed;
    if (offset >= 0x400 || (offset >= 0x070 && offset < 0x090) ||
        (offset >= 0x0c8 && offset < 0x0e0) || offset >= 0x3e0)
        return 1;
    if (offset == 0x060)
        return bit < 4;
    if (offset == 0x068)
        return bit < 2;
    if (offset != 0x05c)
        return 0;
    changed = (uint8_t)(tlb_control ^ (1u << bit));
    return changed == 0x00 || changed == 0x01 ||
        ((changed == 0x03 || changed == 0x07) && flush_by_asid);
}

/* Flips every bit of the page in turn and requires the check to reject
 * each flip outside the fields above, and accept the others. */
static int vmcb_flip_sweep(const lapisid_svm_capability *capability,
                           const lapisid_vmcb_control_layout *layout,
                           int flush_by_asid)
{
    const uint8_t tlb_control = vmcb_page.bytes[0x05c];
    uint32_t offset;
    uint32_t bit;
    for (offset = 0; offset < LAPISID_VMCB_SIZE; ++offset) {
        for (bit = 0; bit < 8; ++bit) {
            const lapisid_status expected =
                vmcb_bit_may_change(offset, bit, tlb_control, flush_by_asid) ?
                LAPISID_STATUS_OK : LAPISID_STATUS_AUDIT_REQUIRED;
            vmcb_page.bytes[offset] = (uint8_t)(vmcb_page.bytes[offset] ^ (1u << bit));
            REQUIRE(lapisid_vmcb_check_control(capability, layout, &vmcb_page) == expected);
            vmcb_page.bytes[offset] = (uint8_t)(vmcb_page.bytes[offset] ^ (1u << bit));
        }
    }
    REQUIRE(memcmp(vmcb_page.bytes, vmcb_image, sizeof(vmcb_image)) == 0);
    return 0;
}

static int test_vmcb_control_check(void)
{
    /* An NMI (type 2), an external interrupt (type 0, vector 20h),
     * vector 0Dh with EV as a software interrupt (type 4) and #UD. */
    static const uint64_t refused_events[4] = {
        UINT64_C(0x0000000080000202), UINT64_C(0x0000000080000020),
        UINT64_C(0x0000000080000c0d), UINT64_C(0x0000000080000306)
    };
    /* Guest CR0 values: real mode at reset (60000010h) and with every bit
     * but PE, then PE alone and PE with PG and ET. */
    static const uint64_t guest_cr0s[4] = {
        UINT64_C(0x0000000060000010), UINT64_C(0xfffffffffffffffe),
        UINT64_C(0x0000000000000001), UINT64_C(0x0000000080000011)
    };
    lapisid_svm_capability capability;
    lapisid_svm_capability legacy;
    lapisid_svm_capability bad;
    lapisid_vmcb_control_layout layout;
    lapisid_vmcb_control_layout other;
    uint32_t i;
    uint32_t bit;
    uint32_t mode;

    REQUIRE(vmcb_test_capabilities(&capability, &legacy) == 0);
    vmcb_test_layout(&layout);

    /* Every single-bit change, with and without FlushByAsid. */
    REQUIRE(vmcb_initialize_passes(&capability, &layout, 0x03) == 0);
    REQUIRE(vmcb_flip_sweep(&capability, &layout, 1) == 0);
    REQUIRE(vmcb_initialize_passes(&legacy, &layout, 0x01) == 0);
    REQUIRE(vmcb_flip_sweep(&legacy, &layout, 0) == 0);

    /* After a #VMEXIT: an interrupt shadow and the guest interrupt mask in
     * 068h, exit fields, nRIP, fetched bytes, host bytes and the state-save
     * area all written, V_TPR 0Fh, TLB_CONTROL reset to 00h. */
    REQUIRE(vmcb_initialize_passes(&capability, &layout, 0x03) == 0);
    vmcb_page.bytes[0x068] = 0x03;
    memset(vmcb_page.bytes + 0x070, 0xff, 0x090 - 0x070);
    memset(vmcb_page.bytes + 0x0c8, 0xff, 0x0e0 - 0x0c8);
    memset(vmcb_page.bytes + 0x3e0, 0xff, 0x400 - 0x3e0);
    memset(vmcb_page.bytes + 0x400, 0xff, LAPISID_VMCB_SIZE - 0x400);
    vmcb_page.bytes[0x060] = 0x0f;
    vmcb_page.bytes[0x05c] = 0x00;
    REQUIRE(lapisid_vmcb_check_control(&capability, &layout, &vmcb_page) == LAPISID_STATUS_OK);
    REQUIRE(lapisid_vmcb_check_control(&legacy, &layout, &vmcb_page) == LAPISID_STATUS_OK);
    vmcb_page.bytes[0x05c] = 0x07; /* this guest, non-global entries */
    REQUIRE(lapisid_vmcb_check_control(&capability, &layout, &vmcb_page) == LAPISID_STATUS_OK);
    REQUIRE(lapisid_vmcb_check_control(&legacy, &layout, &vmcb_page) == LAPISID_STATUS_AUDIT_REQUIRED);
    vmcb_page.bytes[0x05c] = 0x02; /* reserved encoding */
    REQUIRE(lapisid_vmcb_check_control(&capability, &layout, &vmcb_page) == LAPISID_STATUS_AUDIT_REQUIRED);
    vmcb_page.bytes[0x05c] = 0x00;
    vmcb_page.bytes[0x060] = 0x10; /* V_TPR bits 7:4 are SBZ */
    REQUIRE(lapisid_vmcb_check_control(&capability, &layout, &vmcb_page) == LAPISID_STATUS_AUDIT_REQUIRED);
    vmcb_page.bytes[0x060] = 0x0f;
    REQUIRE(lapisid_vmcb_check_control(&capability, &layout, &vmcb_page) == LAPISID_STATUS_OK);
    /* 068h bits 63:2 are SBZ (Table B-1). */
    vmcb_store(vmcb_page.bytes, 0x068, UINT64_C(0xfffffffffffffffc), 8);
    REQUIRE(lapisid_vmcb_check_control(&capability, &layout, &vmcb_page) == LAPISID_STATUS_AUDIT_REQUIRED);
    vmcb_store(vmcb_page.bytes, 0x068, UINT64_C(0x8000000000000003), 8);
    REQUIRE(lapisid_vmcb_check_control(&capability, &layout, &vmcb_page) == LAPISID_STATUS_AUDIT_REQUIRED);
    vmcb_store(vmcb_page.bytes, 0x068, UINT64_C(0x3), 8);
    REQUIRE(lapisid_vmcb_check_control(&capability, &layout, &vmcb_page) == LAPISID_STATUS_OK);

    /* A pointer moved to another valid page, which a range check alone
     * would accept. */
    REQUIRE(vmcb_initialize_passes(&capability, &layout, 0x03) == 0);
    vmcb_store(vmcb_page.bytes, 0x0b0, layout.nested_cr3_pa + 0x1000, 8);
    REQUIRE(lapisid_vmcb_check_control(&capability, &layout, &vmcb_page) == LAPISID_STATUS_AUDIT_REQUIRED);
    vmcb_store(vmcb_page.bytes, 0x0b0, layout.nested_cr3_pa, 8);
    vmcb_store(vmcb_page.bytes, 0x048, layout.iopm_pa, 8);
    REQUIRE(lapisid_vmcb_check_control(&capability, &layout, &vmcb_page) == LAPISID_STATUS_AUDIT_REQUIRED);
    vmcb_store(vmcb_page.bytes, 0x048, layout.msrpm_pa, 8);
    REQUIRE(lapisid_vmcb_check_control(&capability, &layout, &vmcb_page) == LAPISID_STATUS_OK);

    /* The same page against another valid layout. The VMCB does not hold
     * its own address, so vmcb_pa is only placed, not compared. */
    other = layout; other.guest_asid = layout.guest_asid - 1;
    REQUIRE(lapisid_vmcb_check_control(&capability, &other, &vmcb_page) == LAPISID_STATUS_AUDIT_REQUIRED);
    other = layout; other.nested_cr3_pa += 0x1000;
    REQUIRE(lapisid_vmcb_check_control(&capability, &other, &vmcb_page) == LAPISID_STATUS_AUDIT_REQUIRED);
    other = layout; other.iopm_pa += 0x3000;
    REQUIRE(lapisid_vmcb_check_control(&capability, &other, &vmcb_page) == LAPISID_STATUS_AUDIT_REQUIRED);
    other = layout; other.msrpm_pa += 0x2000;
    REQUIRE(lapisid_vmcb_check_control(&capability, &other, &vmcb_page) == LAPISID_STATUS_AUDIT_REQUIRED);
    other = layout; other.vmcb_pa += 0x1000;
    REQUIRE(lapisid_vmcb_check_control(&capability, &other, &vmcb_page) == LAPISID_STATUS_OK);

    /* EVENTINJ: the injections of docs/18 section 8.6 pass, #DB (vector
     * 01h, type 3, V) in any mode and #GP(0) (vector 0Dh, type 3, V, error
     * code 0) in the encoding for the guest's CR0.PE, the state-save CR0 at
     * 558h (400h + 158h, Table B-2): with EV while PE is 1, without EV in
     * real mode, which pushes no error code (section 8.6). Only CR0 bit 0
     * decides. Every single-bit change of an accepted value is refused:
     * another vector or type, EV set or clear, a reserved bit, V clear, an
     * error code. So is every other value of bits 11:0, with V set or
     * clear: no other exception with or without EV, and no other type. So
     * are the events above. A finite test cannot pin a 64-bit set; these
     * are its neighbours that matter. */
    for (mode = 0; mode < 4u; ++mode) {
        const uint64_t gp0 = mode >= 2u ? UINT64_C(0x0000000080000b0d) :
                                          UINT64_C(0x000000008000030d);
        vmcb_store(vmcb_page.bytes, 0x558, guest_cr0s[mode], 8);
        for (i = 0; i < 2u; ++i) {
            const uint64_t event = i == 0 ? gp0 : UINT64_C(0x0000000080000301);
            vmcb_store(vmcb_page.bytes, 0x0a8, event, 8);
            REQUIRE(lapisid_vmcb_check_control(&capability, &layout, &vmcb_page) == LAPISID_STATUS_OK);
            for (bit = 0; bit < 64u; ++bit) {
                vmcb_store(vmcb_page.bytes, 0x0a8, event ^ (UINT64_C(1) << bit), 8);
                REQUIRE(lapisid_vmcb_check_control(&capability, &layout, &vmcb_page) == LAPISID_STATUS_AUDIT_REQUIRED);
            }
        }
        for (i = 0; i < 0x2000u; ++i) {
            const uint64_t event = ((uint64_t)(i >> 12) << 31) | (i & 0xfffu);
            const lapisid_status expected =
                event == 0 || event == gp0 ||
                event == UINT64_C(0x0000000080000301) ?
                LAPISID_STATUS_OK : LAPISID_STATUS_AUDIT_REQUIRED;
            vmcb_store(vmcb_page.bytes, 0x0a8, event, 8);
            REQUIRE(lapisid_vmcb_check_control(&capability, &layout, &vmcb_page) == expected);
        }
        for (i = 0; i < 4u; ++i) {
            vmcb_store(vmcb_page.bytes, 0x0a8, refused_events[i], 8);
            REQUIRE(lapisid_vmcb_check_control(&capability, &layout, &vmcb_page) == LAPISID_STATUS_AUDIT_REQUIRED);
        }
    }
    vmcb_store(vmcb_page.bytes, 0x0a8, 0, 8);
    vmcb_store(vmcb_page.bytes, 0x558, 0, 8);
    REQUIRE(lapisid_vmcb_check_control(&capability, &layout, &vmcb_page) == LAPISID_STATUS_OK);
    /* Dropping the VMRUN or INIT intercept. */
    vmcb_page.bytes[0x010] = 0x7e;
    REQUIRE(lapisid_vmcb_check_control(&capability, &layout, &vmcb_page) == LAPISID_STATUS_AUDIT_REQUIRED);
    vmcb_page.bytes[0x010] = 0x7f;
    vmcb_page.bytes[0x00c] = 0x00;
    REQUIRE(lapisid_vmcb_check_control(&capability, &layout, &vmcb_page) == LAPISID_STATUS_AUDIT_REQUIRED);
    vmcb_page.bytes[0x00c] = 0x08;
    REQUIRE(lapisid_vmcb_check_control(&capability, &layout, &vmcb_page) == LAPISID_STATUS_OK);

    /* Arguments, capability and layout are judged before the page. */
    REQUIRE(lapisid_vmcb_check_control((const lapisid_svm_capability *)0, &layout,
            &vmcb_page) == LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_vmcb_check_control(&capability, (const lapisid_vmcb_control_layout *)0,
            &vmcb_page) == LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_vmcb_check_control(&capability, &layout,
            (const lapisid_vmcb *)0) == LAPISID_STATUS_INVALID_ARGUMENT);
    bad = capability; bad.svm_feature_edx &= ~LAPISID_SVM_EDX_NP;
    REQUIRE(lapisid_vmcb_check_control(&bad, &layout, &vmcb_page) == LAPISID_STATUS_UNSUPPORTED);
    bad = capability; bad.npt_change_tlb_control = 0x01;
    REQUIRE(lapisid_vmcb_check_control(&bad, &layout, &vmcb_page) == LAPISID_STATUS_UNSUPPORTED);
    other = layout; other.guest_asid = 0;
    REQUIRE(lapisid_vmcb_check_control(&capability, &other, &vmcb_page) == LAPISID_STATUS_INVALID_ARGUMENT);
    bad = capability; bad.asid_count = 1;
    REQUIRE(lapisid_vmcb_check_control(&bad, &other, &vmcb_page) == LAPISID_STATUS_UNSUPPORTED);
    vmcb_expected_image(&layout, 0x03);
    REQUIRE(memcmp(vmcb_page.bytes, vmcb_image, sizeof(vmcb_image)) == 0);
    return 0;
}

/* SVM MSR and I/O permission maps. Offsets, bits and MSR numbers are
 * literals from APM Vol. 2 rev. 3.46 Table 15-8 and section 15.10.1, not
 * the header macros. Each map sits between two 4096-byte guards, which
 * keep the map's 4096 alignment and leave no padding in the box. The 5Ah
 * guards of the first map of each kind show a write within 4096 bytes
 * outside the map, and a read there that changes check's answer. The FFh guards of the second
 * show an initialize that reads outside its map and skips work on FFh;
 * other reads outside the map by initialize do not show. */
static struct {
    uint8_t front[4096];
    lapisid_svm_msrpm map;
    uint8_t guard[4096];
} msrpm_box, msrpm_other;
static struct {
    uint8_t front[4096];
    lapisid_svm_iopm map;
    uint8_t guard[4096];
} iopm_box, iopm_other;
static uint8_t map_snapshot[0x3000];
static uint8_t msrpm_seen[0x2000];

static int test_svm_permission_map_layout(void)
{
    REQUIRE(sizeof(lapisid_svm_msrpm) == 0x2000);
    REQUIRE(sizeof(lapisid_svm_iopm) == 0x3000);
    REQUIRE(_Alignof(lapisid_svm_msrpm) == 4096);
    REQUIRE(_Alignof(lapisid_svm_iopm) == 4096);
    return 0;
}

static int map_bytes_are(const uint8_t *bytes, size_t first, size_t end,
                         uint8_t value)
{
    size_t i;
    for (i = first; i < end; ++i) {
        if (bytes[i] != value)
            return 0;
    }
    return 1;
}

/* Builds the MSRPM over junk: the junk is refused first, then the image
 * is all FFh, both guards are untouched, the check passes and writes
 * nothing. */
static int msrpm_builds(uint8_t junk)
{
    memset(&msrpm_box, junk, sizeof(msrpm_box));
    memset(msrpm_box.front, 0x5a, sizeof(msrpm_box.front));
    memset(msrpm_box.guard, 0x5a, sizeof(msrpm_box.guard));
    if (junk != 0xff)
        REQUIRE(lapisid_svm_msrpm_check(&msrpm_box.map) ==
                LAPISID_STATUS_AUDIT_REQUIRED);
    REQUIRE(lapisid_svm_msrpm_initialize(&msrpm_box.map) ==
            LAPISID_STATUS_OK);
    REQUIRE(map_bytes_are(msrpm_box.map.bytes, 0, 0x2000, 0xff));
    REQUIRE(map_bytes_are(msrpm_box.front, 0, 4096, 0x5a));
    REQUIRE(map_bytes_are(msrpm_box.guard, 0, 4096, 0x5a));
    memcpy(map_snapshot, msrpm_box.map.bytes, 0x2000);
    REQUIRE(lapisid_svm_msrpm_check(&msrpm_box.map) == LAPISID_STATUS_OK);
    REQUIRE(memcmp(map_snapshot, msrpm_box.map.bytes, 0x2000) == 0);
    REQUIRE(map_bytes_are(msrpm_box.front, 0, 4096, 0x5a));
    REQUIRE(map_bytes_are(msrpm_box.guard, 0, 4096, 0x5a));
    return 0;
}

/* One bit of a built MSRPM: set; clearing it alone is AUDIT_REQUIRED and
 * the check writes nothing; restoring it is OK. */
static int msrpm_bit_required(uint32_t byte, uint32_t bit)
{
    REQUIRE(byte < 0x2000 && bit < 8);
    REQUIRE(((msrpm_box.map.bytes[byte] >> bit) & 1u) == 1u);
    msrpm_box.map.bytes[byte] =
        (uint8_t)(msrpm_box.map.bytes[byte] & ~(1u << bit));
    memcpy(map_snapshot, msrpm_box.map.bytes, 0x2000);
    REQUIRE(lapisid_svm_msrpm_check(&msrpm_box.map) ==
            LAPISID_STATUS_AUDIT_REQUIRED);
    REQUIRE(memcmp(map_snapshot, msrpm_box.map.bytes, 0x2000) == 0);
    msrpm_box.map.bytes[byte] =
        (uint8_t)(msrpm_box.map.bytes[byte] | (1u << bit));
    REQUIRE(lapisid_svm_msrpm_check(&msrpm_box.map) == LAPISID_STATUS_OK);
    return 0;
}

static int test_svm_msrpm_image(void)
{
    static const uint32_t edges[8] = {
        0x0000, 0x07ff, 0x0800, 0x0fff, 0x1000, 0x17ff, 0x1800, 0x1fff
    };
    static const uint8_t damage[3] = {0x00, 0x7f, 0xfe};
    static const uint8_t one_bit_off[9] = {
        0xfe, 0xfd, 0xfb, 0xf7, 0xef, 0xdf, 0xbf, 0x7f, 0x00
    };
    uint32_t i;
    uint32_t j;
    uint32_t bad;

    /* In main's order these are the process's first MSRPM checks, before
     * any initialize: all FFh passes and all 00h is refused, so a check
     * that refuses until something was built, refuses its first call, or
     * compares with an image that initialize leaves behind shows. */
    memset(&msrpm_other, 0, sizeof(msrpm_other));
    memset(msrpm_other.map.bytes, 0xff, sizeof(msrpm_other.map.bytes));
    REQUIRE(lapisid_svm_msrpm_check(&msrpm_other.map) == LAPISID_STATUS_OK);
    memset(&msrpm_other, 0, sizeof(msrpm_other));
    REQUIRE(lapisid_svm_msrpm_check(&msrpm_other.map) ==
            LAPISID_STATUS_AUDIT_REQUIRED);
    REQUIRE(msrpm_builds(0x00) == 0);
    REQUIRE(msrpm_builds(0x5a) == 0);
    REQUIRE(msrpm_builds(0xff) == 0); /* again, over a built map */
    REQUIRE(lapisid_svm_msrpm_initialize((lapisid_svm_msrpm *)0) ==
            LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_svm_msrpm_check((const lapisid_svm_msrpm *)0) ==
            LAPISID_STATUS_INVALID_ARGUMENT);

    /* Whole bytes at the range edges and at the reserved vector's ends;
     * initialize repairs each, so one that skips work when the last byte
     * is FFh shows. */
    for (i = 0; i < 8; ++i) {
        for (j = 0; j < 3; ++j) {
            msrpm_box.map.bytes[edges[i]] = damage[j];
            REQUIRE(lapisid_svm_msrpm_check(&msrpm_box.map) ==
                    LAPISID_STATUS_AUDIT_REQUIRED);
            REQUIRE(lapisid_svm_msrpm_initialize(&msrpm_box.map) ==
                    LAPISID_STATUS_OK);
            REQUIRE(map_bytes_are(msrpm_box.map.bytes, 0, 0x2000, 0xff));
            REQUIRE(lapisid_svm_msrpm_check(&msrpm_box.map) ==
                    LAPISID_STATUS_OK);
        }
    }
    /* The reserved fourth vector alone, which no MSR uses. */
    memset(msrpm_box.map.bytes + 0x1800, 0, 0x800);
    REQUIRE(lapisid_svm_msrpm_check(&msrpm_box.map) ==
            LAPISID_STATUS_AUDIT_REQUIRED);
    REQUIRE(lapisid_svm_msrpm_initialize(&msrpm_box.map) ==
            LAPISID_STATUS_OK);
    REQUIRE(map_bytes_are(msrpm_box.map.bytes, 0, 0x2000, 0xff));
    /* Damage that keeps the 8- and 16-bit sums of the bytes: 257 bytes
     * from 0800h zeroed (EFER and TSC Ratio among them) and one more bit
     * cleared take exactly 10000h off the sum. */
    memset(msrpm_box.map.bytes + 0x0800, 0, 257);
    msrpm_box.map.bytes[0x1800] = 0xfe;
    REQUIRE(lapisid_svm_msrpm_check(&msrpm_box.map) ==
            LAPISID_STATUS_AUDIT_REQUIRED);
    REQUIRE(lapisid_svm_msrpm_initialize(&msrpm_box.map) ==
            LAPISID_STATUS_OK);
    REQUIRE(map_bytes_are(msrpm_box.map.bytes, 0, 0x2000, 0xff));
    /* Damage that also keeps every XOR of the bytes or of 16-, 32- and
     * 64-bit words: 256 bytes from 0800h zeroed (EFER among them) and bit
     * 7 cleared in two bytes 8 apart, so the sums lose exactly 10000h and
     * the XORs cancel. */
    memset(msrpm_box.map.bytes + 0x0800, 0, 256);
    msrpm_box.map.bytes[0x1000] = 0x7f;
    msrpm_box.map.bytes[0x1008] = 0x7f;
    REQUIRE(lapisid_svm_msrpm_check(&msrpm_box.map) ==
            LAPISID_STATUS_AUDIT_REQUIRED);
    REQUIRE(lapisid_svm_msrpm_initialize(&msrpm_box.map) ==
            LAPISID_STATUS_OK);
    REQUIRE(map_bytes_are(msrpm_box.map.bytes, 0, 0x2000, 0xff));
    /* The same damage at every 256-byte block, so a check that compares
     * exactly only in some region shows. */
    bad = 0;
    for (i = 0; i + 0x100u <= 0x2000u; i += 0x100u) {
        j = (i + 0x108u < 0x2000u) ? i + 0x100u : i - 0x10u;
        memset(msrpm_box.map.bytes + i, 0, 256);
        msrpm_box.map.bytes[j] = 0x7f;
        msrpm_box.map.bytes[j + 8u] = 0x7f;
        if (lapisid_svm_msrpm_check(&msrpm_box.map) !=
                LAPISID_STATUS_AUDIT_REQUIRED ||
            lapisid_svm_msrpm_initialize(&msrpm_box.map) !=
                LAPISID_STATUS_OK ||
            !map_bytes_are(msrpm_box.map.bytes, 0, 0x2000, 0xff))
            ++bad;
    }
    REQUIRE(bad == 0);

    /* Every single bit. */
    for (i = 0; i < 0x2000u * 8u; ++i) {
        msrpm_box.map.bytes[i >> 3] =
            (uint8_t)(msrpm_box.map.bytes[i >> 3] ^ (1u << (i & 7u)));
        REQUIRE(lapisid_svm_msrpm_check(&msrpm_box.map) ==
                LAPISID_STATUS_AUDIT_REQUIRED);
        msrpm_box.map.bytes[i >> 3] =
            (uint8_t)(msrpm_box.map.bytes[i >> 3] ^ (1u << (i & 7u)));
    }
    REQUIRE(map_bytes_are(msrpm_box.map.bytes, 0, 0x2000, 0xff));

    /* One damaged byte at every position, right after a check passed on
     * the same map, each bit cleared in turn: initialize repairs each, so one that samples bytes or
     * trusts an earlier check shows. Counted, then required once. */
    bad = 0;
    for (i = 0; i < 0x2000u; ++i) {
        if (lapisid_svm_msrpm_check(&msrpm_box.map) != LAPISID_STATUS_OK)
            ++bad;
        msrpm_box.map.bytes[i] = one_bit_off[i % 9u];
        if (lapisid_svm_msrpm_initialize(&msrpm_box.map) !=
                LAPISID_STATUS_OK ||
            !map_bytes_are(msrpm_box.map.bytes, 0, 0x2000, 0xff))
            ++bad;
    }
    REQUIRE(bad == 0);
    REQUIRE(lapisid_svm_msrpm_check(&msrpm_box.map) == LAPISID_STATUS_OK);
    REQUIRE(map_bytes_are(msrpm_box.front, 0, 4096, 0x5a));
    REQUIRE(map_bytes_are(msrpm_box.guard, 0, 4096, 0x5a));
    return 0;
}

/* Table 15-8 from its literals, for these tests only: the byte and read
 * bit of a covered MSR; 0 for an MSR outside the map. */
static int msrpm_position(uint32_t msr, uint32_t *byte, uint32_t *read_bit)
{
    static const uint32_t base[3] = {0x00000000u, 0xc0000000u, 0xc0010000u};
    static const uint32_t offset[3] = {0x0000u, 0x0800u, 0x1000u};
    uint32_t r;
    for (r = 0; r < 3; ++r) {
        if (msr >= base[r] && msr - base[r] <= 0x1fffu) {
            *byte = offset[r] + ((msr - base[r]) >> 2);
            *read_bit = 2u * ((msr - base[r]) & 3u);
            return 1;
        }
    }
    return 0;
}

typedef struct {
    uint32_t msr;
    uint32_t write; /* 0 read, 1 write */
    uint32_t byte;
    uint32_t bit;
} msrpm_floor_entry;

static int test_svm_msrpm_floor(void)
{
    /* The accesses no later map may pass through (permission_maps.h,
     * docs/18), then the range edges. Each entry: MSR, access, byte, bit. */
    static const msrpm_floor_entry floor[] = {
        /* writes */
        {0x00000010u, 1, 0x0004, 1}, /* TSC */
        {0x0000001bu, 1, 0x0006, 7}, /* APIC_BASE */
        {0x000001d9u, 1, 0x0076, 3}, /* DebugCtl, LBR virtualization off */
        {0x00000200u, 1, 0x0080, 1}, {0x00000201u, 1, 0x0080, 3},
        {0x00000202u, 1, 0x0080, 5}, {0x00000203u, 1, 0x0080, 7},
        {0x00000204u, 1, 0x0081, 1}, {0x00000205u, 1, 0x0081, 3},
        {0x00000206u, 1, 0x0081, 5}, {0x00000207u, 1, 0x0081, 7},
        {0x00000208u, 1, 0x0082, 1}, {0x00000209u, 1, 0x0082, 3},
        {0x0000020au, 1, 0x0082, 5}, {0x0000020bu, 1, 0x0082, 7},
        {0x0000020cu, 1, 0x0083, 1}, {0x0000020du, 1, 0x0083, 3},
        {0x0000020eu, 1, 0x0083, 5}, {0x0000020fu, 1, 0x0083, 7},
        {0x00000250u, 1, 0x0094, 1}, /* MTRRfix64K_00000 */
        {0x00000258u, 1, 0x0096, 1}, {0x00000259u, 1, 0x0096, 3},
        {0x00000268u, 1, 0x009a, 1}, {0x00000269u, 1, 0x009a, 3},
        {0x0000026au, 1, 0x009a, 5}, {0x0000026bu, 1, 0x009a, 7},
        {0x0000026cu, 1, 0x009b, 1}, {0x0000026du, 1, 0x009b, 3},
        {0x0000026eu, 1, 0x009b, 5}, {0x0000026fu, 1, 0x009b, 7},
        {0x000002ffu, 1, 0x00bf, 7}, /* MTRRdefType */
        {0x00000830u, 1, 0x020c, 1}, /* x2APIC ICR */
        {0xc0000080u, 1, 0x0820, 1}, /* EFER */
        {0xc0000104u, 1, 0x0841, 1}, /* TSC Ratio */
        {0xc0010010u, 1, 0x1004, 1}, /* SYSCFG */
        {0xc0010015u, 1, 0x1005, 3}, /* HWCR */
        {0xc0010016u, 1, 0x1005, 5}, {0xc0010017u, 1, 0x1005, 7}, /* IORR0 */
        {0xc0010018u, 1, 0x1006, 1}, {0xc0010019u, 1, 0x1006, 3}, /* IORR1 */
        {0xc001001au, 1, 0x1006, 5}, /* TOP_MEM */
        {0xc001001du, 1, 0x1007, 3}, /* TOP_MEM2 */
        {0xc0010020u, 1, 0x1008, 1}, /* microcode patch loader */
        {0xc0010058u, 1, 0x1016, 1}, /* MMIO configuration base (PPR) */
        {0xc0010111u, 1, 0x1044, 3}, /* SMBASE */
        {0xc0010112u, 1, 0x1044, 5}, /* SMM_ADDR */
        {0xc0010113u, 1, 0x1044, 7}, /* SMM_MASK */
        {0xc0010114u, 1, 0x1045, 1}, /* VM_CR */
        {0xc0010115u, 1, 0x1045, 3}, /* IGNNE */
        {0xc0010116u, 1, 0x1045, 5}, /* SMM_CTL */
        {0xc0010117u, 1, 0x1045, 7}, /* VM_HSAVE_PA */
        {0xc0010118u, 1, 0x1046, 1}, /* SVM_KEY */
        {0xc0010119u, 1, 0x1046, 3}, /* SMM_KEY */
        {0xc001011bu, 1, 0x1046, 7}, /* Doorbell */
        /* reads */
        {0xc0000080u, 0, 0x0820, 0}, /* EFER: SVME is 1 in every guest */
        {0xc0010114u, 0, 0x1045, 0}, /* VM_CR */
        {0xc0010117u, 0, 0x1045, 6}, /* VM_HSAVE_PA */
        {0xc0000104u, 0, 0x0841, 0}, /* TSC Ratio */
        {0x00000830u, 0, 0x020c, 0}, /* x2APIC ICR */
        /* MTRRs: guest reads return the shadow (docs/18 section 16.4, R5) */
        {0x00000200u, 0, 0x0080, 0}, {0x00000201u, 0, 0x0080, 2},
        {0x00000202u, 0, 0x0080, 4}, {0x00000203u, 0, 0x0080, 6},
        {0x00000204u, 0, 0x0081, 0}, {0x00000205u, 0, 0x0081, 2},
        {0x00000206u, 0, 0x0081, 4}, {0x00000207u, 0, 0x0081, 6},
        {0x00000208u, 0, 0x0082, 0}, {0x00000209u, 0, 0x0082, 2},
        {0x0000020au, 0, 0x0082, 4}, {0x0000020bu, 0, 0x0082, 6},
        {0x0000020cu, 0, 0x0083, 0}, {0x0000020du, 0, 0x0083, 2},
        {0x0000020eu, 0, 0x0083, 4}, {0x0000020fu, 0, 0x0083, 6},
        {0x00000250u, 0, 0x0094, 0}, /* MTRRfix64K_00000 */
        {0x00000258u, 0, 0x0096, 0}, {0x00000259u, 0, 0x0096, 2},
        {0x00000268u, 0, 0x009a, 0}, {0x00000269u, 0, 0x009a, 2},
        {0x0000026au, 0, 0x009a, 4}, {0x0000026bu, 0, 0x009a, 6},
        {0x0000026cu, 0, 0x009b, 0}, {0x0000026du, 0, 0x009b, 2},
        {0x0000026eu, 0, 0x009b, 4}, {0x0000026fu, 0, 0x009b, 6},
        {0x000002ffu, 0, 0x00bf, 6}, /* MTRRdefType */
        /* msr_policy AUDIT_REQUIRED, both accesses */
        {0x0000001bu, 0, 0x0006, 6},
        {0x0000038du, 0, 0x00e3, 2}, {0x0000038du, 1, 0x00e3, 3},
        {0x0000038fu, 0, 0x00e3, 6}, {0x0000038fu, 1, 0x00e3, 7},
        /* range edges */
        {0x00000000u, 0, 0x0000, 0}, {0x00001fffu, 1, 0x07ff, 7},
        {0xc0000000u, 0, 0x0800, 0}, {0xc0001fffu, 1, 0x0fff, 7},
        {0xc0010000u, 0, 0x1000, 0}, {0xc0011fffu, 1, 0x17ff, 7}
    };
    static const uint32_t outside[] = {
        0x00002000u, 0x3fffffffu, 0x40000000u, 0x400000ffu, 0x80000000u,
        0xbfffffffu, 0xc0002000u, 0xc000ffffu, 0xc0012000u, 0xffffffffu
    };
    static const uint32_t base[3] = {0x00000000u, 0xc0000000u, 0xc0010000u};
    uint32_t i;
    uint32_t r;
    uint32_t byte;
    uint32_t bit;

    REQUIRE(msrpm_builds(0x5a) == 0);
    for (i = 0; i < sizeof(floor) / sizeof(floor[0]); ++i) {
        REQUIRE(msrpm_position(floor[i].msr, &byte, &bit) == 1);
        REQUIRE(byte == floor[i].byte && bit + floor[i].write == floor[i].bit);
        REQUIRE(msrpm_bit_required(floor[i].byte, floor[i].bit) == 0);
    }
    /* Clears inside a shared byte fail too: other MSRs only (0820h = 03h),
     * one floor MSR only (0820h = FCh), the reads of floor MSRs that are
     * not in the floor (1045h = EBh), and a byte without floor bits
     * (0840h). */
    msrpm_box.map.bytes[0x0820] = 0x03; /* STAR, LSTAR, CSTAR; EFER kept */
    REQUIRE(lapisid_svm_msrpm_check(&msrpm_box.map) ==
            LAPISID_STATUS_AUDIT_REQUIRED);
    msrpm_box.map.bytes[0x0820] = 0xfc; /* EFER only */
    REQUIRE(lapisid_svm_msrpm_check(&msrpm_box.map) ==
            LAPISID_STATUS_AUDIT_REQUIRED);
    msrpm_box.map.bytes[0x0820] = 0xff;
    msrpm_box.map.bytes[0x1045] = 0xeb; /* IGNNE and SMM_CTL reads */
    REQUIRE(lapisid_svm_msrpm_check(&msrpm_box.map) ==
            LAPISID_STATUS_AUDIT_REQUIRED);
    msrpm_box.map.bytes[0x1045] = 0xff;
    msrpm_box.map.bytes[0x0840] = 0x00; /* FS/GS/KernelGS base, TSC_AUX */
    REQUIRE(lapisid_svm_msrpm_check(&msrpm_box.map) ==
            LAPISID_STATUS_AUDIT_REQUIRED);
    msrpm_box.map.bytes[0x0840] = 0xff;
    REQUIRE(lapisid_svm_msrpm_check(&msrpm_box.map) == LAPISID_STATUS_OK);

    /* The three ranges tile bits 0..BFFFh once each; the reserved vector
     * belongs to no MSR. */
    memset(msrpm_seen, 0, sizeof(msrpm_seen));
    for (r = 0; r < 3; ++r) {
        for (i = 0; i < 0x2000u; ++i) {
            REQUIRE(msrpm_position(base[r] + i, &byte, &bit) == 1);
            REQUIRE(((msrpm_seen[byte] >> bit) & 3u) == 0u);
            msrpm_seen[byte] = (uint8_t)(msrpm_seen[byte] | (3u << bit));
        }
    }
    REQUIRE(map_bytes_are(msrpm_seen, 0, 0x1800, 0xff));
    REQUIRE(map_bytes_are(msrpm_seen, 0x1800, 0x2000, 0x00));
    for (i = 0; i < sizeof(outside) / sizeof(outside[0]); ++i)
        REQUIRE(msrpm_position(outside[i], &byte, &bit) == 0);

    /* P3 decisions: the synthetic range lies outside the map, so it always
     * exits; a covered MSR with any decision but UNSUPPORTED is
     * intercepted both ways. */
    for (i = 0x40000000u; i <= 0x400000ffu; ++i) {
        REQUIRE(lapisid_msr_access_decision(i) ==
                LAPISID_MSR_INJECT_GENERAL_PROTECTION);
        REQUIRE(msrpm_position(i, &byte, &bit) == 0);
    }
    REQUIRE(lapisid_msr_access_decision(0x1bu) == LAPISID_MSR_AUDIT_REQUIRED);
    REQUIRE(lapisid_msr_access_decision(0x38du) == LAPISID_MSR_AUDIT_REQUIRED);
    REQUIRE(lapisid_msr_access_decision(0x38fu) == LAPISID_MSR_AUDIT_REQUIRED);
    for (r = 0; r < 3; ++r) {
        for (i = 0; i < 0x2000u; ++i) {
            if (lapisid_msr_access_decision(base[r] + i) ==
                LAPISID_MSR_UNSUPPORTED)
                continue;
            REQUIRE(msrpm_position(base[r] + i, &byte, &bit) == 1);
            REQUIRE(((msrpm_box.map.bytes[byte] >> bit) & 3u) == 3u);
        }
    }
    return 0;
}

static int iopm_builds(uint8_t junk)
{
    memset(&iopm_box, junk, sizeof(iopm_box));
    memset(iopm_box.front, 0x5a, sizeof(iopm_box.front));
    memset(iopm_box.guard, 0x5a, sizeof(iopm_box.guard));
    if (junk != 0xff)
        REQUIRE(lapisid_svm_iopm_check(&iopm_box.map) ==
                LAPISID_STATUS_AUDIT_REQUIRED);
    REQUIRE(lapisid_svm_iopm_initialize(&iopm_box.map) == LAPISID_STATUS_OK);
    REQUIRE(map_bytes_are(iopm_box.map.bytes, 0, 0x3000, 0xff));
    REQUIRE(map_bytes_are(iopm_box.front, 0, 4096, 0x5a));
    REQUIRE(map_bytes_are(iopm_box.guard, 0, 4096, 0x5a));
    memcpy(map_snapshot, iopm_box.map.bytes, 0x3000);
    REQUIRE(lapisid_svm_iopm_check(&iopm_box.map) == LAPISID_STATUS_OK);
    REQUIRE(memcmp(map_snapshot, iopm_box.map.bytes, 0x3000) == 0);
    REQUIRE(map_bytes_are(iopm_box.front, 0, 4096, 0x5a));
    REQUIRE(map_bytes_are(iopm_box.guard, 0, 4096, 0x5a));
    return 0;
}

static int iopm_bit_required(uint32_t byte, uint32_t bit)
{
    REQUIRE(byte < 0x3000 && bit < 8);
    REQUIRE(((iopm_box.map.bytes[byte] >> bit) & 1u) == 1u);
    iopm_box.map.bytes[byte] =
        (uint8_t)(iopm_box.map.bytes[byte] & ~(1u << bit));
    memcpy(map_snapshot, iopm_box.map.bytes, 0x3000);
    REQUIRE(lapisid_svm_iopm_check(&iopm_box.map) ==
            LAPISID_STATUS_AUDIT_REQUIRED);
    REQUIRE(memcmp(map_snapshot, iopm_box.map.bytes, 0x3000) == 0);
    iopm_box.map.bytes[byte] =
        (uint8_t)(iopm_box.map.bytes[byte] | (1u << bit));
    REQUIRE(lapisid_svm_iopm_check(&iopm_box.map) == LAPISID_STATUS_OK);
    return 0;
}

static int test_svm_iopm_image(void)
{
    /* {byte, bit}: port 0, port 80h, ports CF8h..CFFh, port FFFFh, bits
     * 10000h..10002h (a 2-byte access at FFFFh, 4-byte accesses at FFFDh,
     * FFFEh and FFFFh), the first bit never consulted, the last bit. */
    static const uint32_t named[][2] = {
        {0x0000, 0}, {0x0010, 0},
        {0x019f, 0}, {0x019f, 1}, {0x019f, 2}, {0x019f, 3},
        {0x019f, 4}, {0x019f, 5}, {0x019f, 6}, {0x019f, 7},
        {0x1fff, 7}, {0x2000, 0}, {0x2000, 1}, {0x2000, 2},
        {0x2000, 3}, {0x2fff, 7}
    };
    static const uint32_t edges[5] = {0x0000, 0x1fff, 0x2000, 0x2001, 0x2fff};
    static const uint8_t damage[3] = {0x00, 0x7f, 0xfe};
    static const uint8_t one_bit_off[9] = {
        0xfe, 0xfd, 0xfb, 0xf7, 0xef, 0xdf, 0xbf, 0x7f, 0x00
    };
    uint32_t i;
    uint32_t j;
    uint32_t bad;

    /* The process's first IOPM checks, before any IOPM initialize, in the
     * order opposite to the MSRPM's: all 00h is refused and all FFh
     * passes, so a check that accepts its first call shows here. */
    memset(&iopm_other, 0, sizeof(iopm_other));
    REQUIRE(lapisid_svm_iopm_check(&iopm_other.map) ==
            LAPISID_STATUS_AUDIT_REQUIRED);
    memset(iopm_other.map.bytes, 0xff, sizeof(iopm_other.map.bytes));
    REQUIRE(lapisid_svm_iopm_check(&iopm_other.map) == LAPISID_STATUS_OK);
    memset(&iopm_other, 0, sizeof(iopm_other));
    REQUIRE(iopm_builds(0x00) == 0);
    REQUIRE(iopm_builds(0x5a) == 0);
    REQUIRE(iopm_builds(0xff) == 0); /* again, over a built map */
    REQUIRE(lapisid_svm_iopm_initialize((lapisid_svm_iopm *)0) ==
            LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_svm_iopm_check((const lapisid_svm_iopm *)0) ==
            LAPISID_STATUS_INVALID_ARGUMENT);
    for (i = 0; i < sizeof(named) / sizeof(named[0]); ++i)
        REQUIRE(iopm_bit_required(named[i][0], named[i][1]) == 0);
    for (i = 0; i < 5; ++i) {
        for (j = 0; j < 3; ++j) {
            iopm_box.map.bytes[edges[i]] = damage[j];
            REQUIRE(lapisid_svm_iopm_check(&iopm_box.map) ==
                    LAPISID_STATUS_AUDIT_REQUIRED);
            REQUIRE(lapisid_svm_iopm_initialize(&iopm_box.map) ==
                    LAPISID_STATUS_OK);
            REQUIRE(map_bytes_are(iopm_box.map.bytes, 0, 0x3000, 0xff));
            REQUIRE(lapisid_svm_iopm_check(&iopm_box.map) ==
                    LAPISID_STATUS_OK);
        }
    }
    /* Damage that keeps the 8- and 16-bit sums: ports 0..807h passed
     * through and bit 0 of the last byte cleared. */
    memset(iopm_box.map.bytes, 0, 257);
    iopm_box.map.bytes[0x2fff] = 0xfe;
    REQUIRE(lapisid_svm_iopm_check(&iopm_box.map) ==
            LAPISID_STATUS_AUDIT_REQUIRED);
    REQUIRE(lapisid_svm_iopm_initialize(&iopm_box.map) == LAPISID_STATUS_OK);
    REQUIRE(map_bytes_are(iopm_box.map.bytes, 0, 0x3000, 0xff));
    /* Damage that also keeps every XOR of the bytes or of 16-, 32- and
     * 64-bit words: ports 0..7FFh passed through and bit 7 cleared in two
     * bytes 8 apart. */
    memset(iopm_box.map.bytes, 0, 256);
    iopm_box.map.bytes[0x1000] = 0x7f;
    iopm_box.map.bytes[0x1008] = 0x7f;
    REQUIRE(lapisid_svm_iopm_check(&iopm_box.map) ==
            LAPISID_STATUS_AUDIT_REQUIRED);
    REQUIRE(lapisid_svm_iopm_initialize(&iopm_box.map) == LAPISID_STATUS_OK);
    REQUIRE(map_bytes_are(iopm_box.map.bytes, 0, 0x3000, 0xff));
    /* The same damage at every 256-byte block. */
    bad = 0;
    for (i = 0; i + 0x100u <= 0x3000u; i += 0x100u) {
        j = (i + 0x108u < 0x3000u) ? i + 0x100u : i - 0x10u;
        memset(iopm_box.map.bytes + i, 0, 256);
        iopm_box.map.bytes[j] = 0x7f;
        iopm_box.map.bytes[j + 8u] = 0x7f;
        if (lapisid_svm_iopm_check(&iopm_box.map) !=
                LAPISID_STATUS_AUDIT_REQUIRED ||
            lapisid_svm_iopm_initialize(&iopm_box.map) != LAPISID_STATUS_OK ||
            !map_bytes_are(iopm_box.map.bytes, 0, 0x3000, 0xff))
            ++bad;
    }
    REQUIRE(bad == 0);
    /* Damage only where the processor never looks. */
    iopm_box.map.bytes[0x2000] = 0x07;
    REQUIRE(lapisid_svm_iopm_check(&iopm_box.map) ==
            LAPISID_STATUS_AUDIT_REQUIRED);
    iopm_box.map.bytes[0x2000] = 0xff;
    memset(iopm_box.map.bytes + 0x2001, 0, 0x3000 - 0x2001);
    REQUIRE(lapisid_svm_iopm_check(&iopm_box.map) ==
            LAPISID_STATUS_AUDIT_REQUIRED);
    REQUIRE(lapisid_svm_iopm_initialize(&iopm_box.map) == LAPISID_STATUS_OK);
    REQUIRE(map_bytes_are(iopm_box.map.bytes, 0, 0x3000, 0xff));

    /* Every single bit. */
    for (i = 0; i < 0x3000u * 8u; ++i) {
        iopm_box.map.bytes[i >> 3] =
            (uint8_t)(iopm_box.map.bytes[i >> 3] ^ (1u << (i & 7u)));
        REQUIRE(lapisid_svm_iopm_check(&iopm_box.map) ==
                LAPISID_STATUS_AUDIT_REQUIRED);
        iopm_box.map.bytes[i >> 3] =
            (uint8_t)(iopm_box.map.bytes[i >> 3] ^ (1u << (i & 7u)));
    }
    REQUIRE(map_bytes_are(iopm_box.map.bytes, 0, 0x3000, 0xff));

    /* One damaged byte at every position, right after a passing check. */
    bad = 0;
    for (i = 0; i < 0x3000u; ++i) {
        if (lapisid_svm_iopm_check(&iopm_box.map) != LAPISID_STATUS_OK)
            ++bad;
        iopm_box.map.bytes[i] = one_bit_off[i % 9u];
        if (lapisid_svm_iopm_initialize(&iopm_box.map) != LAPISID_STATUS_OK ||
            !map_bytes_are(iopm_box.map.bytes, 0, 0x3000, 0xff))
            ++bad;
    }
    REQUIRE(bad == 0);
    REQUIRE(lapisid_svm_iopm_check(&iopm_box.map) == LAPISID_STATUS_OK);
    REQUIRE(map_bytes_are(iopm_box.front, 0, 4096, 0x5a));
    REQUIRE(map_bytes_are(iopm_box.guard, 0, 4096, 0x5a));
    return 0;
}

/* Each function works on the map it is given and on no other: a check
 * judges the content of its own argument, whoever wrote it and whatever
 * happened to the map built before, and initialize writes only its
 * argument. */
static int test_svm_permission_map_arguments(void)
{
    REQUIRE(msrpm_builds(0x5a) == 0);
    memset(&msrpm_other, 0, sizeof(msrpm_other));
    memset(msrpm_other.front, 0xff, sizeof(msrpm_other.front));
    memset(msrpm_other.guard, 0xff, sizeof(msrpm_other.guard));
    /* Never built: every byte 00h, so every MSR passed through. */
    REQUIRE(lapisid_svm_msrpm_check(&msrpm_other.map) ==
            LAPISID_STATUS_AUDIT_REQUIRED);
    REQUIRE(lapisid_svm_msrpm_check(&msrpm_box.map) == LAPISID_STATUS_OK);
    /* The content decides, not who wrote it: all FFh without initialize
     * passes. */
    memset(msrpm_other.map.bytes, 0xff, sizeof(msrpm_other.map.bytes));
    REQUIRE(lapisid_svm_msrpm_check(&msrpm_other.map) == LAPISID_STATUS_OK);
    memset(msrpm_other.map.bytes, 0x00, sizeof(msrpm_other.map.bytes));
    msrpm_box.map.bytes[0x0820] = 0xfd; /* EFER writes passed through */
    REQUIRE(lapisid_svm_msrpm_initialize(&msrpm_other.map) ==
            LAPISID_STATUS_OK);
    REQUIRE(map_bytes_are(msrpm_other.map.bytes, 0, 0x2000, 0xff));
    REQUIRE(map_bytes_are(msrpm_other.front, 0, 4096, 0xff));
    REQUIRE(map_bytes_are(msrpm_other.guard, 0, 4096, 0xff));
    REQUIRE(msrpm_box.map.bytes[0x0820] == 0xfd);
    REQUIRE(lapisid_svm_msrpm_check(&msrpm_box.map) ==
            LAPISID_STATUS_AUDIT_REQUIRED);
    REQUIRE(lapisid_svm_msrpm_check(&msrpm_other.map) == LAPISID_STATUS_OK);
    msrpm_other.map.bytes[0x1004] = 0xfd; /* SYSCFG writes passed through */
    REQUIRE(lapisid_svm_msrpm_initialize(&msrpm_box.map) ==
            LAPISID_STATUS_OK);
    REQUIRE(map_bytes_are(msrpm_box.map.bytes, 0, 0x2000, 0xff));
    REQUIRE(msrpm_other.map.bytes[0x1004] == 0xfd);
    REQUIRE(lapisid_svm_msrpm_check(&msrpm_other.map) ==
            LAPISID_STATUS_AUDIT_REQUIRED);
    REQUIRE(lapisid_svm_msrpm_check(&msrpm_box.map) == LAPISID_STATUS_OK);
    /* A good map stays OK after the map built last was damaged. */
    REQUIRE(lapisid_svm_msrpm_initialize(&msrpm_other.map) ==
            LAPISID_STATUS_OK);
    REQUIRE(map_bytes_are(msrpm_other.map.bytes, 0, 0x2000, 0xff));
    msrpm_other.map.bytes[0x1004] = 0xfd;
    REQUIRE(lapisid_svm_msrpm_check(&msrpm_box.map) == LAPISID_STATUS_OK);
    REQUIRE(lapisid_svm_msrpm_check(&msrpm_other.map) ==
            LAPISID_STATUS_AUDIT_REQUIRED);
    REQUIRE(map_bytes_are(msrpm_box.front, 0, 4096, 0x5a));
    REQUIRE(map_bytes_are(msrpm_box.guard, 0, 4096, 0x5a));
    REQUIRE(map_bytes_are(msrpm_other.front, 0, 4096, 0xff));
    REQUIRE(map_bytes_are(msrpm_other.guard, 0, 4096, 0xff));

    REQUIRE(iopm_builds(0x5a) == 0);
    memset(&iopm_other, 0, sizeof(iopm_other));
    memset(iopm_other.front, 0xff, sizeof(iopm_other.front));
    memset(iopm_other.guard, 0xff, sizeof(iopm_other.guard));
    REQUIRE(lapisid_svm_iopm_check(&iopm_other.map) ==
            LAPISID_STATUS_AUDIT_REQUIRED);
    REQUIRE(lapisid_svm_iopm_check(&iopm_box.map) == LAPISID_STATUS_OK);
    memset(iopm_other.map.bytes, 0xff, sizeof(iopm_other.map.bytes));
    REQUIRE(lapisid_svm_iopm_check(&iopm_other.map) == LAPISID_STATUS_OK);
    memset(iopm_other.map.bytes, 0x00, sizeof(iopm_other.map.bytes));
    iopm_box.map.bytes[0x019f] = 0x00; /* CF8h..CFFh passed through */
    REQUIRE(lapisid_svm_iopm_initialize(&iopm_other.map) ==
            LAPISID_STATUS_OK);
    REQUIRE(map_bytes_are(iopm_other.map.bytes, 0, 0x3000, 0xff));
    REQUIRE(map_bytes_are(iopm_other.front, 0, 4096, 0xff));
    REQUIRE(map_bytes_are(iopm_other.guard, 0, 4096, 0xff));
    REQUIRE(iopm_box.map.bytes[0x019f] == 0x00);
    REQUIRE(lapisid_svm_iopm_check(&iopm_box.map) ==
            LAPISID_STATUS_AUDIT_REQUIRED);
    REQUIRE(lapisid_svm_iopm_check(&iopm_other.map) == LAPISID_STATUS_OK);
    iopm_other.map.bytes[0x0010] = 0xfe; /* port 80h passed through */
    REQUIRE(lapisid_svm_iopm_initialize(&iopm_box.map) == LAPISID_STATUS_OK);
    REQUIRE(map_bytes_are(iopm_box.map.bytes, 0, 0x3000, 0xff));
    REQUIRE(iopm_other.map.bytes[0x0010] == 0xfe);
    REQUIRE(lapisid_svm_iopm_check(&iopm_other.map) ==
            LAPISID_STATUS_AUDIT_REQUIRED);
    REQUIRE(lapisid_svm_iopm_check(&iopm_box.map) == LAPISID_STATUS_OK);
    REQUIRE(lapisid_svm_iopm_initialize(&iopm_other.map) ==
            LAPISID_STATUS_OK);
    REQUIRE(map_bytes_are(iopm_other.map.bytes, 0, 0x3000, 0xff));
    iopm_other.map.bytes[0x0010] = 0xfe;
    REQUIRE(lapisid_svm_iopm_check(&iopm_box.map) == LAPISID_STATUS_OK);
    REQUIRE(lapisid_svm_iopm_check(&iopm_other.map) ==
            LAPISID_STATUS_AUDIT_REQUIRED);
    REQUIRE(map_bytes_are(iopm_box.front, 0, 4096, 0x5a));
    REQUIRE(map_bytes_are(iopm_box.guard, 0, 4096, 0x5a));
    REQUIRE(map_bytes_are(iopm_other.front, 0, 4096, 0xff));
    REQUIRE(map_bytes_are(iopm_other.guard, 0, 4096, 0xff));
    return 0;
}

/* The maps beside a VMCB built from the synthetic layout: the baseline
 * turns MSR_PROT and IOIO_PROT on, and a map check still passes where
 * check_control refuses the VMCB, so a map check alone proves nothing
 * about it. */
static int test_svm_permission_maps_with_vmcb(void)
{
    lapisid_svm_capability capabilities[2];
    lapisid_vmcb_control_layout layout;
    uint32_t i;

    REQUIRE(vmcb_test_capabilities(&capabilities[0], &capabilities[1]) == 0);
    vmcb_test_layout(&layout);
    REQUIRE(lapisid_svm_msrpm_initialize(&msrpm_box.map) == LAPISID_STATUS_OK);
    REQUIRE(lapisid_svm_iopm_initialize(&iopm_box.map) == LAPISID_STATUS_OK);
    for (i = 0; i < 2; ++i) {
        REQUIRE(lapisid_vmcb_initialize_control(&capabilities[i], &layout,
                                                &vmcb_page) ==
                LAPISID_STATUS_OK);
        /* 00Ch = 9C440008h: byte 00Fh has MSR_PROT (bit 28) and
         * IOIO_PROT (bit 27) set; 040h and 048h hold the IOPM and MSRPM
         * bases. */
        vmcb_expected_image(&layout, i == 0 ? 0x03 : 0x01);
        REQUIRE(vmcb_page.bytes[0x00f] == 0x9c);
        REQUIRE(memcmp(vmcb_page.bytes + 0x00c, vmcb_image + 0x00c, 4) == 0);
        REQUIRE(memcmp(vmcb_page.bytes + 0x040, vmcb_image + 0x040, 16) == 0);
        REQUIRE(lapisid_vmcb_check_control(&capabilities[i], &layout,
                                           &vmcb_page) == LAPISID_STATUS_OK);
        REQUIRE(lapisid_svm_msrpm_check(&msrpm_box.map) == LAPISID_STATUS_OK);
        REQUIRE(lapisid_svm_iopm_check(&iopm_box.map) == LAPISID_STATUS_OK);
        /* Without MSR_PROT the map decides nothing (section 15.11), yet
         * its own check still passes: both checks are needed. */
        vmcb_page.bytes[0x00f] = (uint8_t)(vmcb_page.bytes[0x00f] ^ 0x10u);
        REQUIRE(lapisid_vmcb_check_control(&capabilities[i], &layout,
                                           &vmcb_page) ==
                LAPISID_STATUS_AUDIT_REQUIRED);
        REQUIRE(lapisid_svm_msrpm_check(&msrpm_box.map) == LAPISID_STATUS_OK);
        /* MSR_PROT back, IOIO_PROT off (94440008h): every port would pass
         * through unaudited, the option the owner refused, so it is
         * refused, while the IOPM, which then decides nothing (section
         * 15.10.2), still passes its own check. */
        vmcb_page.bytes[0x00f] = (uint8_t)(vmcb_page.bytes[0x00f] ^ 0x18u);
        REQUIRE(vmcb_page.bytes[0x00f] == 0x94);
        REQUIRE(lapisid_vmcb_check_control(&capabilities[i], &layout,
                                           &vmcb_page) ==
                LAPISID_STATUS_AUDIT_REQUIRED);
        REQUIRE(lapisid_svm_iopm_check(&iopm_box.map) == LAPISID_STATUS_OK);
        vmcb_page.bytes[0x00f] = (uint8_t)(vmcb_page.bytes[0x00f] ^ 0x08u);
        REQUIRE(lapisid_vmcb_check_control(&capabilities[i], &layout,
                                           &vmcb_page) == LAPISID_STATUS_OK);
    }
    return 0;
}

/* Protected-page ledger. Addresses are synthetic: 16 pages at 1 MiB, 8
 * pages right after them, and 4 pages at 2 MiB (28 records). */
static lapisid_page_record ledger_records[32];
static lapisid_page_ledger page_ledger;
static lapisid_protected_range ledger_ranges[3];
static lapisid_page_ledger ledger_before;
static lapisid_page_record records_before[32];

static void ledger_test_ranges(void)
{
    memset(ledger_ranges, 0, sizeof(ledger_ranges));
    ledger_ranges[0].base = UINT64_C(0x00100000);
    ledger_ranges[0].size = UINT64_C(0x00010000);
    ledger_ranges[1].base = UINT64_C(0x00110000);
    ledger_ranges[1].size = UINT64_C(0x00008000);
    ledger_ranges[2].base = UINT64_C(0x00200000);
    ledger_ranges[2].size = UINT64_C(0x00004000);
}

static lapisid_status ledger_setup(lapisid_backend backend, uint32_t lp_count)
{
    ledger_test_ranges();
    memset(&page_ledger, 0, sizeof(page_ledger));
    memset(ledger_records, 0x5a, sizeof(ledger_records));
    return lapisid_page_ledger_initialize(ledger_ranges, 3, backend, 48,
        lp_count, ledger_records, 28, &page_ledger);
}

static void ledger_snapshot(void)
{
    memcpy(&ledger_before, &page_ledger, sizeof(ledger_before));
    memcpy(records_before, ledger_records, sizeof(records_before));
}

static int ledger_unchanged(void)
{
    return memcmp(&ledger_before, &page_ledger, sizeof(ledger_before)) == 0 &&
        memcmp(records_before, ledger_records, sizeof(records_before)) == 0;
}

static void ledger_restore(void)
{
    memcpy(&page_ledger, &ledger_before, sizeof(page_ledger));
    memcpy(ledger_records, records_before, sizeof(ledger_records));
}

static int ledger_owner_is(uint64_t physical_address, lapisid_page_owner owner,
                           uint32_t logical_processor_index)
{
    lapisid_page_owner found = (lapisid_page_owner)99;
    uint32_t found_lp = UINT32_C(0x1234);
    return lapisid_page_ledger_lookup(&page_ledger, physical_address, &found,
            &found_lp) == LAPISID_STATUS_OK &&
        found == owner && found_lp == logical_processor_index;
}

static int ledger_initialize_fails(const lapisid_protected_range *ranges,
    uint32_t range_count, lapisid_backend backend, uint32_t bits,
    uint32_t lp_count, size_t capacity)
{
    memset(&page_ledger, 0xa5, sizeof(page_ledger));
    memset(ledger_records, 0x5a, sizeof(ledger_records));
    ledger_snapshot();
    REQUIRE(lapisid_page_ledger_initialize(ranges, range_count, backend, bits,
            lp_count, ledger_records, capacity, &page_ledger) ==
            LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(ledger_unchanged());
    return 0;
}

static int ledger_claim_fails(uint64_t physical_address, uint32_t page_count,
    lapisid_page_owner owner, uint32_t logical_processor_index,
    lapisid_status status)
{
    ledger_snapshot();
    REQUIRE(lapisid_page_ledger_claim(&page_ledger, physical_address,
            page_count, owner, logical_processor_index) == status);
    REQUIRE(ledger_unchanged());
    return 0;
}

static int ledger_release_fails(uint64_t physical_address,
    lapisid_page_owner owner, uint32_t logical_processor_index,
    lapisid_status status)
{
    ledger_snapshot();
    REQUIRE(lapisid_page_ledger_release(&page_ledger, physical_address, owner,
            logical_processor_index) == status);
    REQUIRE(ledger_unchanged());
    return 0;
}

/* Fills stack memory that the next call will reuse with a nonzero pattern,
 * so a value that call leaves unwritten is unlikely to read as 0. Call it
 * through a volatile function pointer: inlined, it would paint the caller's
 * own frame instead (clang -O1 does inline a direct call). */
static void paint_stack(void)
{
    volatile unsigned char paint[3072];
    size_t i;
    for (i = 0; i < sizeof(paint); ++i)
        paint[i] = 0xa5;
}

static int test_page_ledger_initialize(void)
{
    static union {
        lapisid_page_ledger ledger;
        lapisid_page_record records[64];
    } alias;
    static struct {
        lapisid_page_ledger ledger;
        lapisid_page_record records[28];
    } adjacent;
    static unsigned char alias_before[sizeof(alias)];
    static union {
        lapisid_page_record records[256];
        struct {
            lapisid_page_record below[16];
            lapisid_page_ledger ledger;
        } inside;
        struct {
            lapisid_page_record below[28];
            lapisid_page_ledger ledger;
        } after;
    } overlap;
    static unsigned char overlap_before[sizeof(overlap)];
    lapisid_protected_range edge[1];
    lapisid_protected_range many[LAPISID_MAX_PROTECTED_RANGES + 1u];
    uint32_t i;
    REQUIRE(sizeof(lapisid_page_record) == 8);
    /* 28 free pages over three ranges, the second adjacent to the first. */
    REQUIRE(ledger_setup(LAPISID_BACKEND_SVM, 16) == LAPISID_STATUS_OK);
    REQUIRE(page_ledger.record_count == 28 && page_ledger.range_count == 3 &&
            page_ledger.first_record[0] == 0 && page_ledger.first_record[1] == 16 &&
            page_ledger.first_record[2] == 24 && page_ledger.initialized == 1 &&
            page_ledger.backend == LAPISID_BACKEND_SVM &&
            page_ledger.physical_address_bits == 48 &&
            page_ledger.logical_processor_count == 16);
    for (i = 0; i < 28; ++i)
        REQUIRE(ledger_records[i].owner == LAPISID_PAGE_FREE &&
                ledger_records[i].claim_pages == 0 &&
                ledger_records[i].reserved == 0 &&
                ledger_records[i].logical_processor_index == LAPISID_LP_INDEX_UNKNOWN);
    /* Records past the ranges' total are not touched. */
    for (i = 28; i < 32; ++i)
        REQUIRE(ledger_records[i].logical_processor_index == UINT32_C(0x5a5a5a5a));
    REQUIRE(ledger_owner_is(UINT64_C(0x00100000), LAPISID_PAGE_FREE, LAPISID_LP_INDEX_UNKNOWN));
    REQUIRE(ledger_owner_is(UINT64_C(0x00117fff), LAPISID_PAGE_FREE, LAPISID_LP_INDEX_UNKNOWN));
    REQUIRE(ledger_owner_is(UINT64_C(0x00203fff), LAPISID_PAGE_FREE, LAPISID_LP_INDEX_UNKNOWN));
    REQUIRE(lapisid_page_ledger_audit(&page_ledger) == LAPISID_STATUS_OK);
    /* The unused range slots are zero, not taken from the caller's ledger or
     * from the stack. */
    memset(&page_ledger, 0xa5, sizeof(page_ledger));
    {
        void (*volatile paint)(void) = paint_stack;
        paint();
    }
    REQUIRE(lapisid_page_ledger_initialize(ledger_ranges, 3, LAPISID_BACKEND_SVM,
            48, 16, ledger_records, 28, &page_ledger) == LAPISID_STATUS_OK);
    for (i = 3; i < LAPISID_MAX_PROTECTED_RANGES; ++i)
        REQUIRE(page_ledger.ranges[i].base == 0 && page_ledger.ranges[i].size == 0 &&
                page_ledger.first_record[i] == 0);

    /* Arguments. Each failure leaves the ledger and records unchanged. */
    REQUIRE(ledger_initialize_fails((const lapisid_protected_range *)0, 3,
            LAPISID_BACKEND_SVM, 48, 16, 28) == 0);
    REQUIRE(ledger_initialize_fails(ledger_ranges, 0, LAPISID_BACKEND_SVM, 48, 16, 28) == 0);
    /* Up to LAPISID_MAX_PROTECTED_RANGES ranges, here one page each. */
    for (i = 0; i < LAPISID_MAX_PROTECTED_RANGES + 1u; ++i) {
        many[i].base = UINT64_C(0x00100000) + UINT64_C(0x2000) * i;
        many[i].size = UINT64_C(0x1000);
    }
    REQUIRE(lapisid_page_ledger_initialize(many, LAPISID_MAX_PROTECTED_RANGES,
            LAPISID_BACKEND_SVM, 48, 1, ledger_records, 32, &page_ledger) ==
            LAPISID_STATUS_OK && page_ledger.record_count == 16 &&
            page_ledger.first_record[15] == 15);
    REQUIRE(ledger_initialize_fails(many, LAPISID_MAX_PROTECTED_RANGES + 1u,
            LAPISID_BACKEND_SVM, 48, 1, 32) == 0);
    REQUIRE(ledger_initialize_fails(ledger_ranges, 3, (lapisid_backend)0, 48, 16, 28) == 0);
    REQUIRE(ledger_initialize_fails(ledger_ranges, 3, (lapisid_backend)3, 48, 16, 28) == 0);
    REQUIRE(ledger_initialize_fails(ledger_ranges, 3, LAPISID_BACKEND_SVM, 0, 16, 28) == 0);
    REQUIRE(ledger_initialize_fails(ledger_ranges, 3, LAPISID_BACKEND_SVM, 53, 16, 28) == 0);
    REQUIRE(ledger_initialize_fails(ledger_ranges, 3, LAPISID_BACKEND_SVM, 48, 0, 28) == 0);
    REQUIRE(ledger_initialize_fails(ledger_ranges, 3, LAPISID_BACKEND_SVM, 48,
            LAPISID_LP_MAX_COUNT + 1u, 28) == 0);
    REQUIRE(ledger_initialize_fails(ledger_ranges, 3, LAPISID_BACKEND_SVM, 48, 16, 27) == 0);
    REQUIRE(lapisid_page_ledger_initialize(ledger_ranges, 3, LAPISID_BACKEND_SVM,
            48, 16, (lapisid_page_record *)0, 28, &page_ledger) ==
            LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_page_ledger_initialize(ledger_ranges, 3, LAPISID_BACKEND_SVM,
            48, 16, ledger_records, 28, (lapisid_page_ledger *)0) ==
            LAPISID_STATUS_INVALID_ARGUMENT);
    /* Boundaries that pass: 52 bits with LAPISID_LP_MAX_COUNT LPs, and the
     * VMX backend with one LP and the narrowest width that holds 2 MiB +
     * 16 KiB. */
    REQUIRE(lapisid_page_ledger_initialize(ledger_ranges, 3, LAPISID_BACKEND_SVM,
            52, LAPISID_LP_MAX_COUNT, ledger_records, 28, &page_ledger) ==
            LAPISID_STATUS_OK);
    REQUIRE(lapisid_page_ledger_initialize(ledger_ranges, 3, LAPISID_BACKEND_VMX,
            22, 1, ledger_records, 28, &page_ledger) == LAPISID_STATUS_OK);
    REQUIRE(ledger_initialize_fails(ledger_ranges, 3, LAPISID_BACKEND_SVM, 21, 16, 28) == 0);
    /* A range may end exactly at 2^bits, not one page past it; with SME
     * the caller passes the reduced width (43 bits on the lab model). */
    edge[0].base = UINT64_C(0x001ff000);
    edge[0].size = UINT64_C(0x1000);
    REQUIRE(lapisid_page_ledger_initialize(edge, 1, LAPISID_BACKEND_SVM, 21, 1,
            ledger_records, 1, &page_ledger) == LAPISID_STATUS_OK);
    edge[0].size = UINT64_C(0x2000);
    REQUIRE(ledger_initialize_fails(edge, 1, LAPISID_BACKEND_SVM, 21, 1, 2) == 0);
    edge[0].base = (UINT64_C(1) << 43) - UINT64_C(0x1000);
    edge[0].size = UINT64_C(0x1000);
    REQUIRE(lapisid_page_ledger_initialize(edge, 1, LAPISID_BACKEND_SVM, 43, 1,
            ledger_records, 1, &page_ledger) == LAPISID_STATUS_OK);
    REQUIRE(ledger_owner_is((UINT64_C(1) << 43) - 1u, LAPISID_PAGE_FREE,
            LAPISID_LP_INDEX_UNKNOWN));
    edge[0].base = UINT64_C(1) << 43;
    REQUIRE(ledger_initialize_fails(edge, 1, LAPISID_BACKEND_SVM, 43, 1, 1) == 0);
    edge[0].base = (UINT64_C(1) << 43) + UINT64_C(0x1000);
    REQUIRE(ledger_initialize_fails(edge, 1, LAPISID_BACKEND_SVM, 43, 1, 1) == 0);
    /* 2^52 bytes: the page count exceeds the capacity without overflow. */
    edge[0].base = 0;
    edge[0].size = UINT64_C(1) << 52;
    REQUIRE(ledger_initialize_fails(edge, 1, LAPISID_BACKEND_SVM, 52, 1, 32) == 0);
    /* Range shape: misaligned base or size, zero size. */
    ledger_test_ranges();
    ledger_ranges[1].base += UINT64_C(0x800);
    REQUIRE(ledger_initialize_fails(ledger_ranges, 3, LAPISID_BACKEND_SVM, 48, 16, 28) == 0);
    ledger_test_ranges();
    ledger_ranges[1].size = UINT64_C(0x8800);
    REQUIRE(ledger_initialize_fails(ledger_ranges, 3, LAPISID_BACKEND_SVM, 48, 16, 32) == 0);
    ledger_test_ranges();
    ledger_ranges[2].size = 0;
    REQUIRE(ledger_initialize_fails(ledger_ranges, 3, LAPISID_BACKEND_SVM, 48, 16, 28) == 0);
    /* Order: descending, equal bases and a one-page overlap fail. */
    ledger_test_ranges();
    ledger_ranges[1] = ledger_ranges[2];
    ledger_ranges[2].base = UINT64_C(0x00110000);
    ledger_ranges[2].size = UINT64_C(0x00008000);
    REQUIRE(ledger_initialize_fails(ledger_ranges, 3, LAPISID_BACKEND_SVM, 48, 16, 28) == 0);
    ledger_test_ranges();
    ledger_ranges[1].base = UINT64_C(0x00100000);
    REQUIRE(ledger_initialize_fails(ledger_ranges, 3, LAPISID_BACKEND_SVM, 48, 16, 28) == 0);
    ledger_test_ranges();
    ledger_ranges[1].base = UINT64_C(0x0010f000);
    REQUIRE(ledger_initialize_fails(ledger_ranges, 3, LAPISID_BACKEND_SVM, 48, 16, 28) == 0);
    /* Records that would cover the ledger are refused without a write;
     * records right after it are accepted. */
    ledger_test_ranges();
    memset(&alias, 0x33, sizeof(alias));
    memcpy(alias_before, &alias, sizeof(alias));
    REQUIRE(lapisid_page_ledger_initialize(ledger_ranges, 3, LAPISID_BACKEND_SVM,
            48, 16, alias.records, 28, &alias.ledger) ==
            LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(memcmp(alias_before, &alias, sizeof(alias)) == 0);
    REQUIRE(lapisid_page_ledger_initialize(ledger_ranges, 3, LAPISID_BACKEND_SVM,
            48, 16, adjacent.records, 28, &adjacent.ledger) == LAPISID_STATUS_OK &&
            lapisid_page_ledger_audit(&adjacent.ledger) == LAPISID_STATUS_OK);
    /* Records that end inside the ledger, or start inside it, are refused
     * without a write; records that end where the ledger starts are
     * accepted. */
    memset(&overlap, 0x33, sizeof(overlap));
    memcpy(overlap_before, &overlap, sizeof(overlap));
    REQUIRE(lapisid_page_ledger_initialize(ledger_ranges, 3, LAPISID_BACKEND_SVM,
            48, 16, overlap.records, 28, &overlap.inside.ledger) ==
            LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_page_ledger_initialize(ledger_ranges, 3, LAPISID_BACKEND_SVM,
            48, 16, &overlap.records[20], 28, &overlap.inside.ledger) ==
            LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(memcmp(overlap_before, &overlap, sizeof(overlap)) == 0);
    REQUIRE(lapisid_page_ledger_initialize(ledger_ranges, 3, LAPISID_BACKEND_SVM,
            48, 16, overlap.records, 28, &overlap.after.ledger) == LAPISID_STATUS_OK &&
            lapisid_page_ledger_audit(&overlap.after.ledger) == LAPISID_STATUS_OK);
    return 0;
}

static int test_page_ledger_claim(void)
{
    const uint32_t shared = LAPISID_LP_INDEX_UNKNOWN;
    const lapisid_status ok = LAPISID_STATUS_OK;
    const lapisid_status invalid = LAPISID_STATUS_INVALID_ARGUMENT;
    const lapisid_status audit = LAPISID_STATUS_AUDIT_REQUIRED;
    lapisid_page_ledger unusable;
    uint32_t lp;
    REQUIRE(ledger_setup(LAPISID_BACKEND_SVM, 4) == ok);
    /* Section 15.11: one shared MSRPM of two contiguous pages. */
    REQUIRE(lapisid_page_ledger_claim(&page_ledger, UINT64_C(0x00100000), 2,
            LAPISID_PAGE_MSR_PERMISSION_MAP, shared) == ok);
    REQUIRE(ledger_owner_is(UINT64_C(0x00100000), LAPISID_PAGE_MSR_PERMISSION_MAP, shared) &&
            ledger_owner_is(UINT64_C(0x00101fff), LAPISID_PAGE_MSR_PERMISSION_MAP, shared) &&
            ledger_owner_is(UINT64_C(0x00102000), LAPISID_PAGE_FREE, shared));
    REQUIRE(ledger_records[0].claim_pages == 2 && ledger_records[1].claim_pages == 0 &&
            ledger_records[1].owner == LAPISID_PAGE_MSR_PERMISSION_MAP);
    REQUIRE(ledger_claim_fails(UINT64_C(0x00108000), 2, LAPISID_PAGE_MSR_PERMISSION_MAP, shared, audit) == 0);
    REQUIRE(ledger_claim_fails(UINT64_C(0x00108000), 1, LAPISID_PAGE_MSR_PERMISSION_MAP, shared, invalid) == 0);
    REQUIRE(ledger_claim_fails(UINT64_C(0x00108000), 3, LAPISID_PAGE_MSR_PERMISSION_MAP, shared, invalid) == 0);
    REQUIRE(ledger_claim_fails(UINT64_C(0x00108000), 2, LAPISID_PAGE_MSR_PERMISSION_MAP, 0, invalid) == 0);
    /* Section 15.10.1: one shared IOPM of 12 KBytes. */
    REQUIRE(lapisid_page_ledger_claim(&page_ledger, UINT64_C(0x00102000), 3,
            LAPISID_PAGE_IO_PERMISSION_MAP, shared) == ok);
    REQUIRE(ledger_claim_fails(UINT64_C(0x00108000), 2, LAPISID_PAGE_IO_PERMISSION_MAP, shared, invalid) == 0);
    REQUIRE(ledger_claim_fails(UINT64_C(0x00108000), 3, LAPISID_PAGE_IO_PERMISSION_MAP, shared, audit) == 0);
    /* One VMCB and one host save area per LP, LPs 0..3 only. */
    for (lp = 0; lp < 4u; ++lp) {
        REQUIRE(lapisid_page_ledger_claim(&page_ledger,
                UINT64_C(0x00105000) + UINT64_C(0x1000) * lp, 1,
                LAPISID_PAGE_CONTROL_PAGE, lp) == ok);
        REQUIRE(lapisid_page_ledger_claim(&page_ledger,
                UINT64_C(0x00109000) + UINT64_C(0x1000) * lp, 1,
                LAPISID_PAGE_HOST_STATE, lp) == ok);
    }
    REQUIRE(ledger_owner_is(UINT64_C(0x00107000), LAPISID_PAGE_CONTROL_PAGE, 2) &&
            ledger_owner_is(UINT64_C(0x0010c000), LAPISID_PAGE_HOST_STATE, 3));
    REQUIRE(ledger_claim_fails(UINT64_C(0x0010d000), 1, LAPISID_PAGE_CONTROL_PAGE, 4, invalid) == 0);
    REQUIRE(ledger_claim_fails(UINT64_C(0x0010d000), 1, LAPISID_PAGE_CONTROL_PAGE, shared, invalid) == 0);
    REQUIRE(ledger_claim_fails(UINT64_C(0x0010d000), 2, LAPISID_PAGE_CONTROL_PAGE, 1, invalid) == 0);
    REQUIRE(ledger_claim_fails(UINT64_C(0x0010d000), 1, LAPISID_PAGE_CONTROL_PAGE, 1, audit) == 0);
    REQUIRE(ledger_claim_fails(UINT64_C(0x0010d000), 1, LAPISID_PAGE_HOST_STATE, 3, audit) == 0);
    REQUIRE(ledger_claim_fails(UINT64_C(0x0010d000), 0, LAPISID_PAGE_HOST_STATE, 3, invalid) == 0);
    /* A run may not cross a range end, even into an adjacent range. */
    REQUIRE(ledger_claim_fails(UINT64_C(0x0010f000), 2, LAPISID_PAGE_HYPERVISOR_IMAGE, shared, audit) == 0);
    REQUIRE(ledger_claim_fails(UINT64_C(0x00117000), 2, LAPISID_PAGE_HYPERVISOR_IMAGE, shared, audit) == 0);
    /* Host stacks: 1..65535 pages, one per LP. */
    REQUIRE(ledger_claim_fails(UINT64_C(0x0010d000), 0, LAPISID_PAGE_HOST_STACK, 0, invalid) == 0);
    REQUIRE(ledger_claim_fails(UINT64_C(0x0010d000), 65536u, LAPISID_PAGE_HOST_STACK, 0, invalid) == 0);
    REQUIRE(ledger_claim_fails(UINT64_C(0x0010d000), 3, LAPISID_PAGE_HOST_STACK, shared, invalid) == 0);
    REQUIRE(ledger_claim_fails(UINT64_C(0x0010d000), 65535u, LAPISID_PAGE_HOST_STACK, 0, audit) == 0);
    REQUIRE(lapisid_page_ledger_claim(&page_ledger, UINT64_C(0x0010d000), 3,
            LAPISID_PAGE_HOST_STACK, 0) == ok);
    REQUIRE(ledger_records[13].claim_pages == 3 && ledger_records[15].claim_pages == 0 &&
            ledger_records[15].logical_processor_index == 0);
    REQUIRE(ledger_claim_fails(UINT64_C(0x00110000), 1, LAPISID_PAGE_HOST_STACK, 0, audit) == 0);
    /* Translation tables: any number of one-page shared claims. */
    for (lp = 0; lp < 4u; ++lp)
        REQUIRE(lapisid_page_ledger_claim(&page_ledger,
                UINT64_C(0x00110000) + UINT64_C(0x1000) * lp, 1,
                LAPISID_PAGE_TRANSLATION_TABLE, shared) == ok);
    /* A claim followed by another claim of its own owner: each stands
     * alone, and releasing one leaves its neighbours. */
    REQUIRE(lapisid_page_ledger_check_claim(&page_ledger, UINT64_C(0x00110000),
            LAPISID_PAGE_TRANSLATION_TABLE, shared, 1) == ok &&
            lapisid_page_ledger_check_claim(&page_ledger, UINT64_C(0x00111000),
            LAPISID_PAGE_TRANSLATION_TABLE, shared, 1) == ok);
    REQUIRE(lapisid_page_ledger_release(&page_ledger, UINT64_C(0x00111000),
            LAPISID_PAGE_TRANSLATION_TABLE, shared) == ok);
    REQUIRE(ledger_owner_is(UINT64_C(0x00110000), LAPISID_PAGE_TRANSLATION_TABLE, shared) &&
            ledger_owner_is(UINT64_C(0x00111000), LAPISID_PAGE_FREE, shared) &&
            ledger_owner_is(UINT64_C(0x00112000), LAPISID_PAGE_TRANSLATION_TABLE, shared));
    REQUIRE(lapisid_page_ledger_claim(&page_ledger, UINT64_C(0x00111000), 1,
            LAPISID_PAGE_TRANSLATION_TABLE, shared) == ok);
    REQUIRE(ledger_claim_fails(UINT64_C(0x00114000), 2, LAPISID_PAGE_TRANSLATION_TABLE, shared, invalid) == 0);
    REQUIRE(ledger_claim_fails(UINT64_C(0x00114000), 1, LAPISID_PAGE_TRANSLATION_TABLE, 0, invalid) == 0);
    /* The hypervisor image: shared, 1..65535 pages, any number of claims. */
    REQUIRE(ledger_claim_fails(UINT64_C(0x00114000), 2, LAPISID_PAGE_HYPERVISOR_IMAGE, 0, invalid) == 0);
    REQUIRE(ledger_claim_fails(UINT64_C(0x00114000), 0, LAPISID_PAGE_HYPERVISOR_IMAGE, shared, invalid) == 0);
    REQUIRE(ledger_claim_fails(UINT64_C(0x00114000), UINT32_MAX, LAPISID_PAGE_HYPERVISOR_IMAGE, shared, invalid) == 0);
    /* claim_pages is 16 bits: 65536 pages is refused by the rule, 65535
     * passes it and then fails the range. */
    REQUIRE(ledger_claim_fails(UINT64_C(0x00114000), 65536u, LAPISID_PAGE_HYPERVISOR_IMAGE, shared, invalid) == 0);
    REQUIRE(ledger_claim_fails(UINT64_C(0x00114000), 65535u, LAPISID_PAGE_HYPERVISOR_IMAGE, shared, audit) == 0);
    REQUIRE(lapisid_page_ledger_claim(&page_ledger, UINT64_C(0x00114000), 2,
            LAPISID_PAGE_HYPERVISOR_IMAGE, shared) == ok);
    REQUIRE(lapisid_page_ledger_claim(&page_ledger, UINT64_C(0x00116000), 2,
            LAPISID_PAGE_HYPERVISOR_IMAGE, shared) == ok);
    /* Owners outside the table, unaligned and unprotected addresses, and
     * pages already owned. */
    REQUIRE(ledger_claim_fails(UINT64_C(0x00200000), 1, LAPISID_PAGE_FREE, shared, invalid) == 0);
    REQUIRE(ledger_claim_fails(UINT64_C(0x00200000), 1, (lapisid_page_owner)8, shared, invalid) == 0);
    REQUIRE(ledger_claim_fails(UINT64_C(0x00200800), 1, LAPISID_PAGE_TRANSLATION_TABLE, shared, invalid) == 0);
    REQUIRE(ledger_claim_fails(UINT64_C(0x00118000), 1, LAPISID_PAGE_TRANSLATION_TABLE, shared, audit) == 0);
    REQUIRE(ledger_claim_fails(UINT64_C(0x001ff000), 1, LAPISID_PAGE_TRANSLATION_TABLE, shared, audit) == 0);
    REQUIRE(ledger_claim_fails(UINT64_C(0x00204000), 1, LAPISID_PAGE_TRANSLATION_TABLE, shared, audit) == 0);
    REQUIRE(ledger_claim_fails(0, 1, LAPISID_PAGE_TRANSLATION_TABLE, shared, audit) == 0);
    REQUIRE(ledger_claim_fails(UINT64_C(0x00101000), 1, LAPISID_PAGE_TRANSLATION_TABLE, shared, audit) == 0);
    REQUIRE(ledger_claim_fails(UINT64_C(0x00203000), 2, LAPISID_PAGE_HYPERVISOR_IMAGE, shared, audit) == 0);
    REQUIRE(lapisid_page_ledger_claim(&page_ledger, UINT64_C(0x00202000), 1,
            LAPISID_PAGE_TRANSLATION_TABLE, shared) == ok);
    REQUIRE(ledger_claim_fails(UINT64_C(0x00201000), 2, LAPISID_PAGE_HYPERVISOR_IMAGE, shared, audit) == 0);
    REQUIRE(lapisid_page_ledger_audit(&page_ledger) == ok);
    /* An unusable ledger. */
    REQUIRE(lapisid_page_ledger_claim((lapisid_page_ledger *)0, UINT64_C(0x00200000), 1,
            LAPISID_PAGE_TRANSLATION_TABLE, shared) == invalid);
    unusable = page_ledger;
    unusable.initialized = 0;
    REQUIRE(lapisid_page_ledger_claim(&unusable, UINT64_C(0x00200000), 1,
            LAPISID_PAGE_TRANSLATION_TABLE, shared) == invalid);
    unusable = page_ledger;
    unusable.range_count = LAPISID_MAX_PROTECTED_RANGES + 1u;
    REQUIRE(lapisid_page_ledger_claim(&unusable, UINT64_C(0x00200000), 1,
            LAPISID_PAGE_TRANSLATION_TABLE, shared) == invalid);
    /* VMX sizes: a one-page MSR bitmap and two I/O bitmaps. */
    REQUIRE(ledger_setup(LAPISID_BACKEND_VMX, 1) == ok);
    REQUIRE(ledger_claim_fails(UINT64_C(0x00100000), 2, LAPISID_PAGE_MSR_PERMISSION_MAP, shared, invalid) == 0);
    REQUIRE(ledger_claim_fails(UINT64_C(0x00100000), 3, LAPISID_PAGE_IO_PERMISSION_MAP, shared, invalid) == 0);
    REQUIRE(lapisid_page_ledger_claim(&page_ledger, UINT64_C(0x00100000), 1,
            LAPISID_PAGE_MSR_PERMISSION_MAP, shared) == ok);
    REQUIRE(lapisid_page_ledger_claim(&page_ledger, UINT64_C(0x00101000), 2,
            LAPISID_PAGE_IO_PERMISSION_MAP, shared) == ok);
    REQUIRE(ledger_claim_fails(UINT64_C(0x00103000), 1, LAPISID_PAGE_CONTROL_PAGE, 1, invalid) == 0);
    REQUIRE(lapisid_page_ledger_audit(&page_ledger) == ok);
    return 0;
}

static int test_page_ledger_allocate_release(void)
{
    const uint32_t shared = LAPISID_LP_INDEX_UNKNOWN;
    const lapisid_status ok = LAPISID_STATUS_OK;
    const lapisid_status invalid = LAPISID_STATUS_INVALID_ARGUMENT;
    const lapisid_status audit = LAPISID_STATUS_AUDIT_REQUIRED;
    uint64_t pa = UINT64_C(0x1234);
    lapisid_page_owner found_owner;
    uint32_t found_lp;
    REQUIRE(ledger_setup(LAPISID_BACKEND_SVM, 2) == ok);
    /* First fit: each claim takes the lowest run that fits. */
    REQUIRE(lapisid_page_ledger_allocate(&page_ledger, 1, LAPISID_PAGE_TRANSLATION_TABLE,
            shared, &pa) == ok && pa == UINT64_C(0x00100000));
    REQUIRE(lapisid_page_ledger_allocate(&page_ledger, 2, LAPISID_PAGE_MSR_PERMISSION_MAP,
            shared, &pa) == ok && pa == UINT64_C(0x00101000));
    REQUIRE(lapisid_page_ledger_allocate(&page_ledger, 3, LAPISID_PAGE_IO_PERMISSION_MAP,
            shared, &pa) == ok && pa == UINT64_C(0x00103000));
    /* A claim followed by a free page is intact. */
    REQUIRE(lapisid_page_ledger_check_claim(&page_ledger, UINT64_C(0x00103000),
            LAPISID_PAGE_IO_PERMISSION_MAP, shared, 3) == ok);
    REQUIRE(lapisid_page_ledger_release(&page_ledger, UINT64_C(0x00100000),
            LAPISID_PAGE_TRANSLATION_TABLE, shared) == ok);
    /* The one-page hole is too small for two pages, then filled by one. */
    REQUIRE(lapisid_page_ledger_allocate(&page_ledger, 2, LAPISID_PAGE_HOST_STACK,
            0, &pa) == ok && pa == UINT64_C(0x00106000));
    REQUIRE(lapisid_page_ledger_allocate(&page_ledger, 1, LAPISID_PAGE_CONTROL_PAGE,
            0, &pa) == ok && pa == UINT64_C(0x00100000));
    /* Pages 8..14 taken, page 15 free: two pages go to the adjacent range,
     * never across the range end; one page then fills page 15. */
    REQUIRE(lapisid_page_ledger_claim(&page_ledger, UINT64_C(0x00108000), 7,
            LAPISID_PAGE_HYPERVISOR_IMAGE, shared) == ok);
    REQUIRE(lapisid_page_ledger_allocate(&page_ledger, 2, LAPISID_PAGE_HYPERVISOR_IMAGE,
            shared, &pa) == ok && pa == UINT64_C(0x00110000));
    REQUIRE(lapisid_page_ledger_allocate(&page_ledger, 1, LAPISID_PAGE_TRANSLATION_TABLE,
            shared, &pa) == ok && pa == UINT64_C(0x0010f000));
    /* Range 1 has pages 18..23 free; five pages fit there, seven nowhere. */
    REQUIRE(lapisid_page_ledger_allocate(&page_ledger, 5, LAPISID_PAGE_HOST_STACK,
            1, &pa) == ok && pa == UINT64_C(0x00112000));
    pa = UINT64_C(0x1234);
    ledger_snapshot();
    REQUIRE(lapisid_page_ledger_allocate(&page_ledger, 7, LAPISID_PAGE_HYPERVISOR_IMAGE,
            shared, &pa) == LAPISID_STATUS_UNSUPPORTED && pa == UINT64_C(0x1234));
    REQUIRE(ledger_unchanged());
    REQUIRE(lapisid_page_ledger_allocate(&page_ledger, 4, LAPISID_PAGE_HYPERVISOR_IMAGE,
            shared, &pa) == ok && pa == UINT64_C(0x00200000));
    REQUIRE(lapisid_page_ledger_allocate(&page_ledger, 1, LAPISID_PAGE_TRANSLATION_TABLE,
            shared, &pa) == ok && pa == UINT64_C(0x00117000));
    /* Full: nothing is written and *pa is unchanged. */
    pa = UINT64_C(0x1234);
    ledger_snapshot();
    REQUIRE(lapisid_page_ledger_allocate(&page_ledger, 1, LAPISID_PAGE_TRANSLATION_TABLE,
            shared, &pa) == LAPISID_STATUS_UNSUPPORTED && pa == UINT64_C(0x1234));
    REQUIRE(ledger_unchanged());
    /* Limits and rules come before the search, with no write. */
    REQUIRE(lapisid_page_ledger_allocate(&page_ledger, 2, LAPISID_PAGE_MSR_PERMISSION_MAP,
            shared, &pa) == audit && pa == UINT64_C(0x1234));
    REQUIRE(lapisid_page_ledger_allocate(&page_ledger, 1, LAPISID_PAGE_CONTROL_PAGE,
            0, &pa) == audit);
    REQUIRE(lapisid_page_ledger_allocate(&page_ledger, 1, LAPISID_PAGE_MSR_PERMISSION_MAP,
            shared, &pa) == invalid);
    REQUIRE(lapisid_page_ledger_allocate(&page_ledger, 1, LAPISID_PAGE_CONTROL_PAGE,
            2, &pa) == invalid);
    REQUIRE(lapisid_page_ledger_allocate(&page_ledger, 1, LAPISID_PAGE_TRANSLATION_TABLE,
            shared, (uint64_t *)0) == invalid);
    REQUIRE(lapisid_page_ledger_allocate((lapisid_page_ledger *)0, 1,
            LAPISID_PAGE_TRANSLATION_TABLE, shared, &pa) == invalid);
    REQUIRE(ledger_unchanged() && pa == UINT64_C(0x1234));
    REQUIRE(lapisid_page_ledger_audit(&page_ledger) == ok);

    /* check_claim: exactly this claim starts here. */
    REQUIRE(lapisid_page_ledger_check_claim(&page_ledger, UINT64_C(0x00101000),
            LAPISID_PAGE_MSR_PERMISSION_MAP, shared, 2) == ok);
    REQUIRE(lapisid_page_ledger_check_claim(&page_ledger, UINT64_C(0x00101000),
            LAPISID_PAGE_MSR_PERMISSION_MAP, shared, 1) == audit);
    REQUIRE(lapisid_page_ledger_check_claim(&page_ledger, UINT64_C(0x00101000),
            LAPISID_PAGE_MSR_PERMISSION_MAP, 0, 2) == audit);
    REQUIRE(lapisid_page_ledger_check_claim(&page_ledger, UINT64_C(0x00101000),
            LAPISID_PAGE_IO_PERMISSION_MAP, shared, 2) == audit);
    REQUIRE(lapisid_page_ledger_check_claim(&page_ledger, UINT64_C(0x00102000),
            LAPISID_PAGE_MSR_PERMISSION_MAP, shared, 2) == audit);
    REQUIRE(lapisid_page_ledger_check_claim(&page_ledger, UINT64_C(0x00118000),
            LAPISID_PAGE_MSR_PERMISSION_MAP, shared, 2) == audit);
    REQUIRE(lapisid_page_ledger_check_claim(&page_ledger, UINT64_C(0x00101800),
            LAPISID_PAGE_MSR_PERMISSION_MAP, shared, 2) == invalid);
    REQUIRE(lapisid_page_ledger_check_claim(&page_ledger, UINT64_C(0x00101000),
            LAPISID_PAGE_FREE, shared, 2) == invalid);
    REQUIRE(lapisid_page_ledger_check_claim((const lapisid_page_ledger *)0,
            UINT64_C(0x00101000), LAPISID_PAGE_MSR_PERMISSION_MAP, shared, 2) == invalid);
    REQUIRE(lapisid_page_ledger_check_claim(&page_ledger, UINT64_C(0x00100000),
            LAPISID_PAGE_CONTROL_PAGE, 0, 1) == ok);

    /* Release: exact owner and LP, from the first page, whole claim. */
    REQUIRE(ledger_release_fails(UINT64_C(0x00101000), LAPISID_PAGE_IO_PERMISSION_MAP, shared, audit) == 0);
    REQUIRE(ledger_release_fails(UINT64_C(0x00101000), LAPISID_PAGE_MSR_PERMISSION_MAP, 0, audit) == 0);
    REQUIRE(ledger_release_fails(UINT64_C(0x00102000), LAPISID_PAGE_MSR_PERMISSION_MAP, shared, audit) == 0);
    REQUIRE(ledger_release_fails(UINT64_C(0x00101800), LAPISID_PAGE_MSR_PERMISSION_MAP, shared, invalid) == 0);
    REQUIRE(ledger_release_fails(UINT64_C(0x00118000), LAPISID_PAGE_MSR_PERMISSION_MAP, shared, audit) == 0);
    REQUIRE(ledger_release_fails(UINT64_C(0x00101000), LAPISID_PAGE_FREE, shared, invalid) == 0);
    REQUIRE(lapisid_page_ledger_release((lapisid_page_ledger *)0, UINT64_C(0x00101000),
            LAPISID_PAGE_MSR_PERMISSION_MAP, shared) == invalid);
    /* The claim may be followed by another owner's claim, end its range, or
     * fill a range; records past the ledger's are never read. */
    REQUIRE(lapisid_page_ledger_check_claim(&page_ledger, UINT64_C(0x00110000),
            LAPISID_PAGE_HYPERVISOR_IMAGE, shared, 2) == ok);
    REQUIRE(lapisid_page_ledger_check_claim(&page_ledger, UINT64_C(0x0010f000),
            LAPISID_PAGE_TRANSLATION_TABLE, shared, 1) == ok);
    ledger_records[28].owner = LAPISID_PAGE_HYPERVISOR_IMAGE;
    ledger_records[28].claim_pages = 0;
    ledger_records[28].reserved = 0;
    ledger_records[28].logical_processor_index = shared;
    REQUIRE(lapisid_page_ledger_check_claim(&page_ledger, UINT64_C(0x00200000),
            LAPISID_PAGE_HYPERVISOR_IMAGE, shared, 4) == ok);
    /* A damaged claim is not released, not even partly: a reserved byte
     * set, a later page that differs or claims to start a claim, a count
     * past the range end, and a count cut short so a continuation follows
     * it. */
    ledger_records[1].reserved = 1;
    REQUIRE(ledger_release_fails(UINT64_C(0x00101000), LAPISID_PAGE_MSR_PERMISSION_MAP, shared, audit) == 0);
    ledger_records[1].reserved = 0;
    ledger_records[2].reserved = 1;
    REQUIRE(ledger_release_fails(UINT64_C(0x00101000), LAPISID_PAGE_MSR_PERMISSION_MAP, shared, audit) == 0);
    ledger_records[2].reserved = 0;
    ledger_records[2].owner = LAPISID_PAGE_IO_PERMISSION_MAP;
    REQUIRE(ledger_release_fails(UINT64_C(0x00101000), LAPISID_PAGE_MSR_PERMISSION_MAP, shared, audit) == 0);
    ledger_records[2].owner = LAPISID_PAGE_MSR_PERMISSION_MAP;
    ledger_records[2].logical_processor_index = 0;
    REQUIRE(ledger_release_fails(UINT64_C(0x00101000), LAPISID_PAGE_MSR_PERMISSION_MAP, shared, audit) == 0);
    REQUIRE(lapisid_page_ledger_check_claim(&page_ledger, UINT64_C(0x00101000),
            LAPISID_PAGE_MSR_PERMISSION_MAP, shared, 2) == audit);
    ledger_records[2].logical_processor_index = shared;
    ledger_records[4].claim_pages = 1;
    REQUIRE(ledger_release_fails(UINT64_C(0x00103000), LAPISID_PAGE_IO_PERMISSION_MAP, shared, audit) == 0);
    ledger_records[4].claim_pages = 0;
    ledger_records[15].claim_pages = 2;
    REQUIRE(ledger_release_fails(UINT64_C(0x0010f000), LAPISID_PAGE_TRANSLATION_TABLE, shared, audit) == 0);
    ledger_records[15].claim_pages = 1;
    ledger_records[24].claim_pages = 5; /* record 28 would continue it */
    REQUIRE(ledger_release_fails(UINT64_C(0x00200000), LAPISID_PAGE_HYPERVISOR_IMAGE, shared, audit) == 0);
    ledger_records[24].claim_pages = 4;
    ledger_records[6].claim_pages = 1;
    REQUIRE(ledger_release_fails(UINT64_C(0x00106000), LAPISID_PAGE_HOST_STACK, 0, audit) == 0);
    REQUIRE(lapisid_page_ledger_check_claim(&page_ledger, UINT64_C(0x00106000),
            LAPISID_PAGE_HOST_STACK, 0, 1) == audit);
    ledger_records[6].claim_pages = 2;
    REQUIRE(lapisid_page_ledger_check_claim(&page_ledger, UINT64_C(0x00106000),
            LAPISID_PAGE_HOST_STACK, 0, 2) == ok);
    REQUIRE(lapisid_page_ledger_audit(&page_ledger) == ok);
    /* A clean release frees every page and lifts the one-claim limit. */
    REQUIRE(lapisid_page_ledger_release(&page_ledger, UINT64_C(0x00101000),
            LAPISID_PAGE_MSR_PERMISSION_MAP, shared) == ok);
    REQUIRE(ledger_owner_is(UINT64_C(0x00101000), LAPISID_PAGE_FREE, shared) &&
            ledger_owner_is(UINT64_C(0x00102fff), LAPISID_PAGE_FREE, shared));
    REQUIRE(ledger_records[1].claim_pages == 0 && ledger_records[2].owner == LAPISID_PAGE_FREE);
    REQUIRE(lapisid_page_ledger_allocate(&page_ledger, 2, LAPISID_PAGE_MSR_PERMISSION_MAP,
            shared, &pa) == ok && pa == UINT64_C(0x00101000));
    /* Releasing a per-LP claim resets the LP index too. */
    REQUIRE(lapisid_page_ledger_release(&page_ledger, UINT64_C(0x00100000),
            LAPISID_PAGE_CONTROL_PAGE, 0) == ok);
    REQUIRE(ledger_owner_is(UINT64_C(0x00100000), LAPISID_PAGE_FREE, shared));
    REQUIRE(lapisid_page_ledger_audit(&page_ledger) == ok);
    REQUIRE(lapisid_page_ledger_allocate(&page_ledger, 1, LAPISID_PAGE_CONTROL_PAGE,
            0, &pa) == ok && pa == UINT64_C(0x00100000));
    REQUIRE(lapisid_page_ledger_audit(&page_ledger) == ok);
    /* Every operation decodes the whole ledger first: damage in one claim
     * stops claims, allocations, releases and queries everywhere, with no
     * write. The third page of the IOPM claim as a claim start of its own: */
    ledger_records[5].claim_pages = 1;
    REQUIRE(lapisid_page_ledger_audit(&page_ledger) == audit);
    REQUIRE(ledger_release_fails(UINT64_C(0x00105000), LAPISID_PAGE_IO_PERMISSION_MAP, shared, audit) == 0);
    REQUIRE(lapisid_page_ledger_check_claim(&page_ledger, UINT64_C(0x00105000),
            LAPISID_PAGE_IO_PERMISSION_MAP, shared, 1) == audit);
    REQUIRE(ledger_release_fails(UINT64_C(0x00200000), LAPISID_PAGE_HYPERVISOR_IMAGE, shared, audit) == 0);
    REQUIRE(lapisid_page_ledger_check_claim(&page_ledger, UINT64_C(0x00200000),
            LAPISID_PAGE_HYPERVISOR_IMAGE, shared, 4) == audit);
    ledger_records[5].claim_pages = 0;
    /* The last five pages of the image claim at 108000h as a claim the
     * image rule would allow: */
    ledger_records[10].claim_pages = 5;
    REQUIRE(ledger_release_fails(UINT64_C(0x0010a000), LAPISID_PAGE_HYPERVISOR_IMAGE, shared, audit) == 0);
    REQUIRE(lapisid_page_ledger_check_claim(&page_ledger, UINT64_C(0x0010a000),
            LAPISID_PAGE_HYPERVISOR_IMAGE, shared, 5) == audit);
    ledger_records[10].claim_pages = 0;
    /* The second page of the MSRPM claim reading as free: it is neither
     * claimed, nor allocated, nor reported free. */
    ledger_records[2].owner = LAPISID_PAGE_FREE;
    REQUIRE(ledger_claim_fails(UINT64_C(0x00102000), 1, LAPISID_PAGE_TRANSLATION_TABLE, shared, audit) == 0);
    pa = UINT64_C(0x1234);
    ledger_snapshot();
    REQUIRE(lapisid_page_ledger_allocate(&page_ledger, 1, LAPISID_PAGE_TRANSLATION_TABLE,
            shared, &pa) == audit && pa == UINT64_C(0x1234));
    REQUIRE(ledger_unchanged());
    found_owner = (lapisid_page_owner)99;
    found_lp = UINT32_C(0x1234);
    REQUIRE(lapisid_page_ledger_lookup(&page_ledger, UINT64_C(0x00102000), &found_owner,
            &found_lp) == audit && found_owner == (lapisid_page_owner)99 &&
            found_lp == UINT32_C(0x1234));
    ledger_records[2].owner = LAPISID_PAGE_MSR_PERMISSION_MAP;
    REQUIRE(lapisid_page_ledger_audit(&page_ledger) == ok);
    /* An address outside every range names no record, even one whose page
     * number is the index of a claim start: page 0 would be record 0, the
     * VMCB claim of LP 0 at 100000h. */
    REQUIRE(ledger_release_fails(UINT64_C(0), LAPISID_PAGE_CONTROL_PAGE, 0, audit) == 0);
    REQUIRE(lapisid_page_ledger_check_claim(&page_ledger, UINT64_C(0),
            LAPISID_PAGE_CONTROL_PAGE, 0, 1) == audit);
    found_owner = (lapisid_page_owner)99;
    found_lp = UINT32_C(0x1234);
    REQUIRE(lapisid_page_ledger_lookup(&page_ledger, UINT64_C(0), &found_owner,
            &found_lp) == audit && found_owner == (lapisid_page_owner)99 &&
            found_lp == UINT32_C(0x1234));
    REQUIRE(lapisid_page_ledger_check_claim(&page_ledger, UINT64_C(0x00100000),
            LAPISID_PAGE_CONTROL_PAGE, 0, 1) == ok);
    return 0;
}

static int test_page_ledger_audit(void)
{
    const uint32_t shared = LAPISID_LP_INDEX_UNKNOWN;
    const lapisid_status ok = LAPISID_STATUS_OK;
    const lapisid_status audit = LAPISID_STATUS_AUDIT_REQUIRED;
    lapisid_page_ledger unusable;
    lapisid_page_owner owner = (lapisid_page_owner)99;
    uint32_t lp = UINT32_C(0x1234);
    REQUIRE(ledger_setup(LAPISID_BACKEND_SVM, 2) == ok);
    /* Records 0-1 MSRPM, 2-4 IOPM, 5 VMCB LP 0, 6-8 stack LP 1, 14 table,
     * one-page image claims at 15 and 27 that end their ranges, and a
     * two-page image claim at 16-17. Record 28, past the ledger, looks like
     * a continuation of the claim at 27. */
    REQUIRE(lapisid_page_ledger_claim(&page_ledger, UINT64_C(0x00100000), 2,
            LAPISID_PAGE_MSR_PERMISSION_MAP, shared) == ok);
    REQUIRE(lapisid_page_ledger_claim(&page_ledger, UINT64_C(0x00102000), 3,
            LAPISID_PAGE_IO_PERMISSION_MAP, shared) == ok);
    REQUIRE(lapisid_page_ledger_claim(&page_ledger, UINT64_C(0x00105000), 1,
            LAPISID_PAGE_CONTROL_PAGE, 0) == ok);
    REQUIRE(lapisid_page_ledger_claim(&page_ledger, UINT64_C(0x00106000), 3,
            LAPISID_PAGE_HOST_STACK, 1) == ok);
    REQUIRE(lapisid_page_ledger_claim(&page_ledger, UINT64_C(0x0010e000), 1,
            LAPISID_PAGE_TRANSLATION_TABLE, shared) == ok);
    REQUIRE(lapisid_page_ledger_claim(&page_ledger, UINT64_C(0x0010f000), 1,
            LAPISID_PAGE_HYPERVISOR_IMAGE, shared) == ok);
    REQUIRE(lapisid_page_ledger_claim(&page_ledger, UINT64_C(0x00203000), 1,
            LAPISID_PAGE_HYPERVISOR_IMAGE, shared) == ok);
    REQUIRE(lapisid_page_ledger_claim(&page_ledger, UINT64_C(0x00110000), 2,
            LAPISID_PAGE_HYPERVISOR_IMAGE, shared) == ok);
    ledger_records[28].owner = LAPISID_PAGE_HYPERVISOR_IMAGE;
    ledger_records[28].claim_pages = 0;
    ledger_records[28].reserved = 0;
    ledger_records[28].logical_processor_index = shared;
    REQUIRE(lapisid_page_ledger_audit(&page_ledger) == ok);
    ledger_snapshot();
#define LEDGER_DAMAGE(statement) do { \
    statement; \
    REQUIRE(lapisid_page_ledger_audit(&page_ledger) == audit); \
    ledger_restore(); \
    REQUIRE(lapisid_page_ledger_audit(&page_ledger) == ok); \
} while (0)
    /* Free pages must be exactly free. */
    LEDGER_DAMAGE(ledger_records[20].logical_processor_index = 0);
    LEDGER_DAMAGE(ledger_records[20].claim_pages = 1);
    LEDGER_DAMAGE(ledger_records[20].reserved = 1);
    /* Claim starts: reserved clear, a count, and an owner from the table. */
    LEDGER_DAMAGE(ledger_records[0].reserved = 1);
    LEDGER_DAMAGE(ledger_records[2].claim_pages = 0);
    LEDGER_DAMAGE(ledger_records[0].owner = 8);
    LEDGER_DAMAGE(ledger_records[0].owner = 0xff);
    /* Later pages continue their claim. */
    LEDGER_DAMAGE(ledger_records[3].claim_pages = 1);
    LEDGER_DAMAGE(ledger_records[17].claim_pages = 1); /* image: no claim limit */
    LEDGER_DAMAGE(ledger_records[4].owner = LAPISID_PAGE_MSR_PERMISSION_MAP);
    /* Claim limits hold over the whole ledger, to its last record: a second
     * VMCB claim for LP 0 there. */
    LEDGER_DAMAGE(ledger_records[27].owner = LAPISID_PAGE_CONTROL_PAGE;
                  ledger_records[27].logical_processor_index = 0);
    LEDGER_DAMAGE(ledger_records[7].logical_processor_index = 0);
    LEDGER_DAMAGE(ledger_records[8].reserved = 1);
    /* A count past the range end, even with the next range adjacent, and a
     * count cut short so a continuation is left without its start. */
    LEDGER_DAMAGE(ledger_records[15].claim_pages = 2);
    LEDGER_DAMAGE(ledger_records[27].claim_pages = 2);
    LEDGER_DAMAGE(ledger_records[6].claim_pages = 2);
    /* Rules: sizes, scope and LP bound. */
    LEDGER_DAMAGE((ledger_records[0].claim_pages = 1,
                   ledger_records[1].claim_pages = 1));
    LEDGER_DAMAGE((ledger_records[9].owner = LAPISID_PAGE_MSR_PERMISSION_MAP,
                   ledger_records[9].claim_pages = 2,
                   ledger_records[10].owner = LAPISID_PAGE_MSR_PERMISSION_MAP));
    LEDGER_DAMAGE(ledger_records[5].logical_processor_index = 2);
    LEDGER_DAMAGE(ledger_records[5].logical_processor_index = shared);
    LEDGER_DAMAGE(ledger_records[14].logical_processor_index = 0);
    LEDGER_DAMAGE(ledger_records[15].logical_processor_index = 1);
    /* A second VMCB for LP 0, written behind the API. */
    LEDGER_DAMAGE((ledger_records[20].owner = LAPISID_PAGE_CONTROL_PAGE,
                   ledger_records[20].claim_pages = 1,
                   ledger_records[20].logical_processor_index = 0));
#undef LEDGER_DAMAGE
    /* A second VMCB for LP 1 is not a duplicate. */
    ledger_records[20].owner = LAPISID_PAGE_CONTROL_PAGE;
    ledger_records[20].claim_pages = 1;
    ledger_records[20].logical_processor_index = 1;
    REQUIRE(lapisid_page_ledger_audit(&page_ledger) == ok);
    ledger_restore();
    /* lookup refuses an owner outside the table and leaves outputs alone. */
    ledger_records[5].owner = 8;
    REQUIRE(lapisid_page_ledger_lookup(&page_ledger, UINT64_C(0x00105000), &owner,
            &lp) == audit && owner == (lapisid_page_owner)99 && lp == UINT32_C(0x1234));
    ledger_restore();
    REQUIRE(lapisid_page_ledger_lookup(&page_ledger, UINT64_C(0x00118000), &owner,
            &lp) == audit && owner == (lapisid_page_owner)99 && lp == UINT32_C(0x1234));
    REQUIRE(lapisid_page_ledger_lookup(&page_ledger, UINT64_C(0x000fffff), &owner,
            &lp) == audit);
    REQUIRE(lapisid_page_ledger_lookup(&page_ledger, UINT64_C(0x00105000),
            (lapisid_page_owner *)0, &lp) == LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_page_ledger_lookup(&page_ledger, UINT64_C(0x00105000), &owner,
            (uint32_t *)0) == LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_page_ledger_lookup(&page_ledger, UINT64_C(0x00105fff), &owner,
            &lp) == ok && owner == LAPISID_PAGE_CONTROL_PAGE && lp == 0);
    /* Unusable ledgers. */
    REQUIRE(lapisid_page_ledger_audit((const lapisid_page_ledger *)0) ==
            LAPISID_STATUS_INVALID_ARGUMENT);
    unusable = page_ledger;
    unusable.initialized = 0;
    REQUIRE(lapisid_page_ledger_audit(&unusable) == LAPISID_STATUS_INVALID_ARGUMENT);
    unusable = page_ledger;
    unusable.records = (lapisid_page_record *)0;
    REQUIRE(lapisid_page_ledger_audit(&unusable) == LAPISID_STATUS_INVALID_ARGUMENT);
    unusable = page_ledger;
    unusable.range_count = 0;
    REQUIRE(lapisid_page_ledger_audit(&unusable) == LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_page_ledger_lookup(&unusable, UINT64_C(0x00105000), &owner,
            &lp) == LAPISID_STATUS_INVALID_ARGUMENT);
    /* Every operation re-checks the header against what
     * lapisid_page_ledger_initialize writes; any other header could index
     * records past the ledger's, so it is INVALID_ARGUMENT. */
#define LEDGER_HEADER_DAMAGE(statement) do { \
    uint64_t damaged_pa = UINT64_C(0x1234); \
    lapisid_page_owner damaged_owner = (lapisid_page_owner)99; \
    uint32_t damaged_lp = UINT32_C(0x1234); \
    unusable = page_ledger; \
    statement; \
    REQUIRE(lapisid_page_ledger_audit(&unusable) == LAPISID_STATUS_INVALID_ARGUMENT); \
    REQUIRE(lapisid_page_ledger_check_claim(&unusable, UINT64_C(0x00105000), \
            LAPISID_PAGE_CONTROL_PAGE, 0, 1) == LAPISID_STATUS_INVALID_ARGUMENT); \
    REQUIRE(lapisid_page_ledger_claim(&unusable, UINT64_C(0x00109000), 1, \
            LAPISID_PAGE_CONTROL_PAGE, 1) == LAPISID_STATUS_INVALID_ARGUMENT); \
    REQUIRE(lapisid_page_ledger_allocate(&unusable, 1, \
            LAPISID_PAGE_TRANSLATION_TABLE, shared, &damaged_pa) == \
            LAPISID_STATUS_INVALID_ARGUMENT && damaged_pa == UINT64_C(0x1234)); \
    REQUIRE(lapisid_page_ledger_release(&unusable, UINT64_C(0x00105000), \
            LAPISID_PAGE_CONTROL_PAGE, 0) == LAPISID_STATUS_INVALID_ARGUMENT); \
    REQUIRE(lapisid_page_ledger_lookup(&unusable, UINT64_C(0x00105000), \
            &damaged_owner, &damaged_lp) == LAPISID_STATUS_INVALID_ARGUMENT && \
            damaged_owner == (lapisid_page_owner)99 && \
            damaged_lp == UINT32_C(0x1234)); \
    REQUIRE(ledger_unchanged()); \
} while (0)
    /* With the intact header each of those calls succeeds and writes. */
    ledger_snapshot();
    REQUIRE(lapisid_page_ledger_check_claim(&page_ledger, UINT64_C(0x00105000),
            LAPISID_PAGE_CONTROL_PAGE, 0, 1) == ok);
    {
        uint64_t intact_pa = 0;
        REQUIRE(lapisid_page_ledger_lookup(&page_ledger, UINT64_C(0x00105000),
                &owner, &lp) == ok && owner == LAPISID_PAGE_CONTROL_PAGE && lp == 0);
        REQUIRE(lapisid_page_ledger_claim(&page_ledger, UINT64_C(0x00109000), 1,
                LAPISID_PAGE_CONTROL_PAGE, 1) == ok);
        REQUIRE(lapisid_page_ledger_allocate(&page_ledger, 1,
                LAPISID_PAGE_TRANSLATION_TABLE, shared, &intact_pa) == ok &&
                intact_pa == UINT64_C(0x0010a000));
        REQUIRE(lapisid_page_ledger_release(&page_ledger, UINT64_C(0x00105000),
                LAPISID_PAGE_CONTROL_PAGE, 0) == ok);
    }
    ledger_restore();
    LEDGER_HEADER_DAMAGE(unusable.initialized = 2);
    LEDGER_HEADER_DAMAGE(unusable.backend = (lapisid_backend)0);
    LEDGER_HEADER_DAMAGE(unusable.backend = (lapisid_backend)3);
    LEDGER_HEADER_DAMAGE(unusable.physical_address_bits = 0);
    LEDGER_HEADER_DAMAGE(unusable.physical_address_bits = 53);
    LEDGER_HEADER_DAMAGE(unusable.physical_address_bits = 21);
    LEDGER_HEADER_DAMAGE(unusable.logical_processor_count = 0);
    LEDGER_HEADER_DAMAGE(unusable.logical_processor_count = LAPISID_LP_MAX_COUNT + 1u);
    LEDGER_HEADER_DAMAGE(unusable.range_count = 2);
    LEDGER_HEADER_DAMAGE(unusable.range_count = 4);
    LEDGER_HEADER_DAMAGE(unusable.range_count = LAPISID_MAX_PROTECTED_RANGES + 1u);
    LEDGER_HEADER_DAMAGE(unusable.ranges[1].base += UINT64_C(0x800));
    LEDGER_HEADER_DAMAGE(unusable.ranges[1].base = UINT64_C(0x0010f000));
    LEDGER_HEADER_DAMAGE(unusable.ranges[1].base = UINT64_C(0x000f0000));
    LEDGER_HEADER_DAMAGE(unusable.ranges[2].size = 0);
    LEDGER_HEADER_DAMAGE(unusable.ranges[2].size = UINT64_C(0x4800));
    LEDGER_HEADER_DAMAGE(unusable.ranges[2].size = UINT64_C(0x5000));
    LEDGER_HEADER_DAMAGE(unusable.first_record[0] = 1);
    LEDGER_HEADER_DAMAGE(unusable.first_record[2] = 23);
    LEDGER_HEADER_DAMAGE(unusable.record_count = 27);
    LEDGER_HEADER_DAMAGE(unusable.record_count = 29);
    /* No ranges and no records at all is not a header initialize writes. */
    LEDGER_HEADER_DAMAGE(unusable.range_count = 0; unusable.record_count = 0);
#undef LEDGER_HEADER_DAMAGE
    /* 22 bits still hold every range. */
    unusable = page_ledger;
    unusable.physical_address_bits = 22;
    REQUIRE(lapisid_page_ledger_audit(&unusable) == ok);
    return 0;
}

/* A builder over two protected ranges, 16 pages at 128 MiB and 4 pages at
 * 144 MiB, with its four tables in the first four pages. */
static lapisid_status setup_owned_translation(translation_fixture *fixture,
    lapisid_backend backend, int swap_ranges)
{
    size_t i;
    memset(fixture, 0, sizeof(*fixture));
    fixture->ranges[0].base = UINT64_C(0x08000000);
    fixture->ranges[0].size = UINT64_C(0x00010000);
    fixture->ranges[1].base = UINT64_C(0x09000000);
    fixture->ranges[1].size = UINT64_C(0x00004000);
    if (swap_ranges) {
        const lapisid_protected_range first = fixture->ranges[0];
        fixture->ranges[0] = fixture->ranges[1];
        fixture->ranges[1] = first;
    }
    for (i = 0; i < LAPISID_TRANSLATION_TABLE_COUNT; ++i) {
        fixture->locations[i].table = &fixture->tables[i];
        fixture->locations[i].physical_address =
            UINT64_C(0x08000000) + UINT64_C(0x1000) * i;
    }
    return lapisid_translation_builder_initialize(fixture->locations,
        LAPISID_TRANSLATION_TABLE_COUNT, fixture->records, 16,
        fixture->ranges, 2, backend, &fixture->builder);
}

static lapisid_status owned_ledger_setup_bits(const translation_fixture *fixture,
    lapisid_backend backend, uint32_t physical_address_bits)
{
    lapisid_status status;
    uint32_t i;
    memset(&page_ledger, 0, sizeof(page_ledger));
    status = lapisid_page_ledger_initialize(fixture->ranges, 2, backend,
        physical_address_bits, 2, ledger_records, 20, &page_ledger);
    for (i = 0; status == LAPISID_STATUS_OK && i < LAPISID_TRANSLATION_TABLE_COUNT; ++i)
        status = lapisid_page_ledger_claim(&page_ledger,
            UINT64_C(0x08000000) + UINT64_C(0x1000) * i, 1,
            LAPISID_PAGE_TRANSLATION_TABLE, LAPISID_LP_INDEX_UNKNOWN);
    return status;
}

static lapisid_status owned_ledger_setup(const translation_fixture *fixture,
                                         lapisid_backend backend)
{
    return owned_ledger_setup_bits(fixture, backend, 48);
}

/* An SVM owned_ledger_setup at the given width, plus the MSRPM, IOPM and
 * LP 0 VMCB claims of the VMCB layout used below. */
static lapisid_status owned_vmcb_ledger_setup(const translation_fixture *fixture,
                                              uint32_t physical_address_bits)
{
    lapisid_status status = owned_ledger_setup_bits(fixture,
        LAPISID_BACKEND_SVM, physical_address_bits);
    if (status == LAPISID_STATUS_OK)
        status = lapisid_page_ledger_claim(&page_ledger, UINT64_C(0x08004000), 2,
            LAPISID_PAGE_MSR_PERMISSION_MAP, LAPISID_LP_INDEX_UNKNOWN);
    if (status == LAPISID_STATUS_OK)
        status = lapisid_page_ledger_claim(&page_ledger, UINT64_C(0x08006000), 3,
            LAPISID_PAGE_IO_PERMISSION_MAP, LAPISID_LP_INDEX_UNKNOWN);
    if (status == LAPISID_STATUS_OK)
        status = lapisid_page_ledger_claim(&page_ledger, UINT64_C(0x08009000), 1,
            LAPISID_PAGE_CONTROL_PAGE, 0);
    return status;
}

static int test_page_ledger_translation_and_vmcb(void)
{
    static translation_fixture fixture;
    static translation_fixture other;
    const uint32_t shared = LAPISID_LP_INDEX_UNKNOWN;
    const lapisid_status ok = LAPISID_STATUS_OK;
    const lapisid_status invalid = LAPISID_STATUS_INVALID_ARGUMENT;
    const lapisid_status audit = LAPISID_STATUS_AUDIT_REQUIRED;
    lapisid_translation_builder unbuilt;
    lapisid_svm_capability capability;
    lapisid_svm_capability legacy;
    lapisid_vmcb_control_layout layout;
    lapisid_vmcb_control_layout wrong;
    lapisid_protected_range intruder_range;
    lapisid_page_ledger damaged_header;
    uint32_t position;
    uint32_t entry;
    REQUIRE(setup_owned_translation(&fixture, LAPISID_BACKEND_SVM, 0) == ok);
    REQUIRE(owned_ledger_setup(&fixture, LAPISID_BACKEND_SVM) == ok);
    REQUIRE(lapisid_page_ledger_check_translation(&page_ledger, &fixture.builder) == ok);
    /* Each table must be a TRANSLATION_TABLE page, and no other page is. */
    REQUIRE(lapisid_page_ledger_release(&page_ledger, UINT64_C(0x08002000),
            LAPISID_PAGE_TRANSLATION_TABLE, shared) == ok);
    REQUIRE(lapisid_page_ledger_check_translation(&page_ledger, &fixture.builder) == audit);
    REQUIRE(lapisid_page_ledger_claim(&page_ledger, UINT64_C(0x08002000), 1,
            LAPISID_PAGE_HYPERVISOR_IMAGE, shared) == ok);
    REQUIRE(lapisid_page_ledger_check_translation(&page_ledger, &fixture.builder) == audit);
    REQUIRE(lapisid_page_ledger_release(&page_ledger, UINT64_C(0x08002000),
            LAPISID_PAGE_HYPERVISOR_IMAGE, shared) == ok);
    REQUIRE(lapisid_page_ledger_claim(&page_ledger, UINT64_C(0x08002000), 1,
            LAPISID_PAGE_TRANSLATION_TABLE, shared) == ok);
    REQUIRE(lapisid_page_ledger_claim(&page_ledger, UINT64_C(0x09003000), 1,
            LAPISID_PAGE_TRANSLATION_TABLE, shared) == ok);
    REQUIRE(lapisid_page_ledger_check_translation(&page_ledger, &fixture.builder) == audit);
    REQUIRE(lapisid_page_ledger_release(&page_ledger, UINT64_C(0x09003000),
            LAPISID_PAGE_TRANSLATION_TABLE, shared) == ok);
    REQUIRE(lapisid_page_ledger_check_translation(&page_ledger, &fixture.builder) == ok);
    /* The last table moved: four table pages, one not the builder's. */
    REQUIRE(lapisid_page_ledger_release(&page_ledger, UINT64_C(0x08003000),
            LAPISID_PAGE_TRANSLATION_TABLE, shared) == ok);
    REQUIRE(lapisid_page_ledger_claim(&page_ledger, UINT64_C(0x09003000), 1,
            LAPISID_PAGE_TRANSLATION_TABLE, shared) == ok);
    REQUIRE(lapisid_page_ledger_check_translation(&page_ledger, &fixture.builder) == audit);
    REQUIRE(lapisid_page_ledger_release(&page_ledger, UINT64_C(0x09003000),
            LAPISID_PAGE_TRANSLATION_TABLE, shared) == ok);
    REQUIRE(lapisid_page_ledger_claim(&page_ledger, UINT64_C(0x08003000), 1,
            LAPISID_PAGE_TRANSLATION_TABLE, shared) == ok);
    REQUIRE(lapisid_page_ledger_check_translation(&page_ledger, &fixture.builder) == ok);
    /* So is the root: four table pages, the root's not among them. */
    REQUIRE(lapisid_page_ledger_release(&page_ledger, UINT64_C(0x08000000),
            LAPISID_PAGE_TRANSLATION_TABLE, shared) == ok);
    REQUIRE(lapisid_page_ledger_claim(&page_ledger, UINT64_C(0x09003000), 1,
            LAPISID_PAGE_TRANSLATION_TABLE, shared) == ok);
    REQUIRE(lapisid_page_ledger_check_translation(&page_ledger, &fixture.builder) == audit);
    REQUIRE(lapisid_page_ledger_release(&page_ledger, UINT64_C(0x09003000),
            LAPISID_PAGE_TRANSLATION_TABLE, shared) == ok);
    REQUIRE(lapisid_page_ledger_claim(&page_ledger, UINT64_C(0x08000000), 1,
            LAPISID_PAGE_TRANSLATION_TABLE, shared) == ok);
    REQUIRE(lapisid_page_ledger_check_translation(&page_ledger, &fixture.builder) == ok);
    /* A table record with an LP index, written behind the API. */
    ledger_snapshot();
    ledger_records[0].logical_processor_index = 0;
    REQUIRE(lapisid_page_ledger_check_translation(&page_ledger, &fixture.builder) == audit);
    ledger_restore();
    /* Backend and protected ranges must equal the ledger's, in order. */
    REQUIRE(setup_owned_translation(&other, LAPISID_BACKEND_VMX, 0) == ok);
    REQUIRE(lapisid_page_ledger_check_translation(&page_ledger, &other.builder) == audit);
    REQUIRE(setup_owned_translation(&other, LAPISID_BACKEND_SVM, 1) == ok);
    REQUIRE(lapisid_page_ledger_check_translation(&page_ledger, &other.builder) == audit);
    REQUIRE(setup_owned_translation(&other, LAPISID_BACKEND_SVM, 0) == ok);
    other.builder.protected_range_count = 1;
    REQUIRE(lapisid_page_ledger_check_translation(&page_ledger, &other.builder) == audit);
    REQUIRE(setup_owned_translation(&other, LAPISID_BACKEND_SVM, 0) == ok);
    other.builder.protected_ranges[1].size = UINT64_C(0x00003000);
    REQUIRE(lapisid_page_ledger_check_translation(&page_ledger, &other.builder) == audit);
    REQUIRE(setup_owned_translation(&other, LAPISID_BACKEND_SVM, 0) == ok);
    other.builder.protected_ranges[1].base = UINT64_C(0x0a000000);
    REQUIRE(lapisid_page_ledger_check_translation(&page_ledger, &other.builder) == audit);
    /* Range 0, which holds the tables, compares the same way: one more page,
     * then the same pages from one page lower. */
    REQUIRE(setup_owned_translation(&other, LAPISID_BACKEND_SVM, 0) == ok);
    other.builder.protected_ranges[0].size = UINT64_C(0x00011000);
    REQUIRE(lapisid_page_ledger_check_translation(&page_ledger, &other.builder) == audit);
    other.builder.protected_ranges[0].base = UINT64_C(0x07fff000);
    REQUIRE(lapisid_page_ledger_check_translation(&page_ledger, &other.builder) == audit);
    unbuilt = fixture.builder;
    unbuilt.initialized = 0;
    REQUIRE(lapisid_page_ledger_check_translation(&page_ledger, &unbuilt) == invalid);
    REQUIRE(lapisid_page_ledger_check_translation(&page_ledger,
            (const lapisid_translation_builder *)0) == invalid);
    REQUIRE(lapisid_page_ledger_check_translation((const lapisid_page_ledger *)0,
            &fixture.builder) == invalid);

    /* VMCB pages: MSRPM 4-5, IOPM 6-8, VMCB LP 0 at 9, LP 1 at 10, the host
     * save area of LP 0 at 11. */
    REQUIRE(lapisid_page_ledger_claim(&page_ledger, UINT64_C(0x08004000), 2,
            LAPISID_PAGE_MSR_PERMISSION_MAP, shared) == ok);
    REQUIRE(lapisid_page_ledger_claim(&page_ledger, UINT64_C(0x08006000), 3,
            LAPISID_PAGE_IO_PERMISSION_MAP, shared) == ok);
    REQUIRE(lapisid_page_ledger_claim(&page_ledger, UINT64_C(0x08009000), 1,
            LAPISID_PAGE_CONTROL_PAGE, 0) == ok);
    REQUIRE(lapisid_page_ledger_claim(&page_ledger, UINT64_C(0x0800a000), 1,
            LAPISID_PAGE_CONTROL_PAGE, 1) == ok);
    REQUIRE(lapisid_page_ledger_claim(&page_ledger, UINT64_C(0x0800b000), 1,
            LAPISID_PAGE_HOST_STATE, 0) == ok);
    REQUIRE(lapisid_page_ledger_audit(&page_ledger) == ok);
    REQUIRE(lapisid_page_ledger_check_claim(&page_ledger, UINT64_C(0x0800b000),
            LAPISID_PAGE_HOST_STATE, 0, 1) == ok);
    memset(&layout, 0, sizeof(layout));
    layout.vmcb_pa = UINT64_C(0x08009000);
    layout.msrpm_pa = UINT64_C(0x08004000);
    layout.iopm_pa = UINT64_C(0x08006000);
    layout.nested_cr3_pa = UINT64_C(0x08000000);
    layout.guest_asid = 1;
    ledger_snapshot();
    REQUIRE(lapisid_vmcb_check_ownership(&page_ledger, &fixture.builder, &layout, 0) == ok);
    REQUIRE(ledger_unchanged());
    /* A ledger header initialize could not have written is
     * INVALID_ARGUMENT here too, as in every ledger operation, even while
     * the builder still matches the ledger's ranges. */
    damaged_header = page_ledger;
    damaged_header.record_count += 1u;
    REQUIRE(lapisid_page_ledger_check_translation(&damaged_header, &fixture.builder) == invalid);
    REQUIRE(lapisid_vmcb_check_ownership(&damaged_header, &fixture.builder, &layout, 0) == invalid);
    damaged_header = page_ledger;
    damaged_header.first_record[1] += 1u;
    REQUIRE(lapisid_page_ledger_check_translation(&damaged_header, &fixture.builder) == invalid);
    damaged_header = page_ledger;
    damaged_header.ranges[1].size += UINT64_C(0x1000);
    REQUIRE(lapisid_page_ledger_check_translation(&damaged_header, &fixture.builder) == invalid);
    damaged_header = page_ledger;
    damaged_header.initialized = 2;
    REQUIRE(lapisid_page_ledger_check_translation(&damaged_header, &fixture.builder) == invalid);
    REQUIRE(lapisid_vmcb_check_ownership(&damaged_header, &fixture.builder, &layout, 0) == invalid);
    /* The same for the other header fields initialize checks: the backend,
     * the width, the LP count, no ranges at all, a range that overlaps the
     * one before it while the record total still matches, and no record
     * array. */
    damaged_header = page_ledger;
    damaged_header.backend = (lapisid_backend)0;
    REQUIRE(lapisid_page_ledger_check_translation(&damaged_header, &fixture.builder) == invalid);
    damaged_header = page_ledger;
    damaged_header.physical_address_bits = 53;
    REQUIRE(lapisid_page_ledger_check_translation(&damaged_header, &fixture.builder) == invalid);
    damaged_header = page_ledger;
    damaged_header.logical_processor_count = 0;
    REQUIRE(lapisid_page_ledger_check_translation(&damaged_header, &fixture.builder) == invalid);
    damaged_header = page_ledger;
    damaged_header.range_count = 0;
    damaged_header.record_count = 0;
    REQUIRE(lapisid_page_ledger_check_translation(&damaged_header, &fixture.builder) == invalid);
    damaged_header = page_ledger;
    damaged_header.ranges[1].base = UINT64_C(0x08008000);
    REQUIRE(lapisid_page_ledger_check_translation(&damaged_header, &fixture.builder) == invalid);
    damaged_header = page_ledger;
    damaged_header.records = (lapisid_page_record *)0;
    REQUIRE(lapisid_page_ledger_check_translation(&damaged_header, &fixture.builder) == invalid);
    REQUIRE(ledger_unchanged());
    /* The layout is also a valid control layout for the gate's capability. */
    REQUIRE(vmcb_test_capabilities(&capability, &legacy) == 0);
    REQUIRE(lapisid_vmcb_initialize_control(&capability, &layout, &vmcb_page) == ok &&
            lapisid_vmcb_check_control(&capability, &layout, &vmcb_page) == ok);
    /* check_translation audits the builder's tables against its mapping
     * log: a leaf retargeted at a protected page, or a leaf the log lacks,
     * is refused there and by check_ownership. */
    REQUIRE(lapisid_translation_builder_map_4k(&fixture.builder, 0,
            UINT64_C(0x10000000), LAPISID_MEMORY_READ | LAPISID_MEMORY_WRITE,
            6, 0) == ok);
    REQUIRE(fixture.tables[3].entries[0] != 0);
    REQUIRE(lapisid_page_ledger_check_translation(&page_ledger, &fixture.builder) == ok);
    REQUIRE(lapisid_vmcb_check_ownership(&page_ledger, &fixture.builder, &layout, 0) == ok);
    fixture.tables[3].entries[0] ^= UINT64_C(0x10000000) ^ UINT64_C(0x08009000);
    REQUIRE(lapisid_page_ledger_check_translation(&page_ledger, &fixture.builder) == audit);
    REQUIRE(lapisid_vmcb_check_ownership(&page_ledger, &fixture.builder, &layout, 0) == audit);
    fixture.tables[3].entries[0] ^= UINT64_C(0x10000000) ^ UINT64_C(0x08009000);
    fixture.tables[3].entries[0] ^= UINT64_C(0x10000000) ^ UINT64_C(0x08000000);
    REQUIRE(lapisid_page_ledger_check_translation(&page_ledger, &fixture.builder) == audit);
    fixture.tables[3].entries[0] ^= UINT64_C(0x10000000) ^ UINT64_C(0x08000000);
    fixture.tables[3].entries[1] = fixture.tables[3].entries[0] ^
        (UINT64_C(0x10000000) ^ UINT64_C(0x08004000));
    REQUIRE(lapisid_page_ledger_check_translation(&page_ledger, &fixture.builder) == audit);
    REQUIRE(lapisid_vmcb_check_ownership(&page_ledger, &fixture.builder, &layout, 0) == audit);
    fixture.tables[3].entries[1] = 0;
    REQUIRE(lapisid_page_ledger_check_translation(&page_ledger, &fixture.builder) == ok);
    /* A malformed builder is INVALID_ARGUMENT, as in its own audit. */
    unbuilt = fixture.builder;
    unbuilt.initialized = 7;
    REQUIRE(lapisid_page_ledger_check_translation(&page_ledger, &unbuilt) == invalid);
    unbuilt = fixture.builder;
    unbuilt.table_count = 0;
    REQUIRE(lapisid_page_ledger_check_translation(&page_ledger, &unbuilt) == invalid);
    unbuilt = fixture.builder;
    unbuilt.mappings = (lapisid_mapping_record *)0;
    REQUIRE(lapisid_page_ledger_check_translation(&page_ledger, &unbuilt) == invalid);
    unbuilt = fixture.builder;
    unbuilt.tables[0].table = (lapisid_translation_table *)0;
    REQUIRE(lapisid_page_ledger_check_translation(&page_ledger, &unbuilt) == invalid);
    unbuilt = fixture.builder;
    unbuilt.tables[1].physical_address = unbuilt.tables[0].physical_address;
    REQUIRE(lapisid_page_ledger_check_translation(&page_ledger, &unbuilt) == invalid);
    REQUIRE(lapisid_vmcb_check_ownership(&page_ledger, &unbuilt, &layout, 0) == invalid);
    /* The four tables belong to one builder. A second builder over the
     * same tables, protecting only the table pages, maps LP 0's VMCB page
     * into them; the first builder's audit finds the leaf it never wrote. */
    intruder_range.base = UINT64_C(0x08000000);
    intruder_range.size = UINT64_C(0x00004000);
    REQUIRE(lapisid_translation_builder_initialize(fixture.locations,
            LAPISID_TRANSLATION_TABLE_COUNT, other.records, 16, &intruder_range,
            1, LAPISID_BACKEND_SVM, &other.builder) == ok);
    REQUIRE(lapisid_translation_builder_map_4k(&other.builder, UINT64_C(0x1000),
            UINT64_C(0x08009000), LAPISID_MEMORY_READ | LAPISID_MEMORY_WRITE,
            6, 0) == ok);
    REQUIRE(lapisid_page_ledger_check_translation(&page_ledger, &other.builder) == audit);
    REQUIRE(lapisid_page_ledger_check_translation(&page_ledger, &fixture.builder) == audit);
    REQUIRE(lapisid_vmcb_check_ownership(&page_ledger, &fixture.builder, &layout, 0) == audit);
    REQUIRE(setup_owned_translation(&fixture, LAPISID_BACKEND_SVM, 0) == ok);
    REQUIRE(lapisid_vmcb_check_ownership(&page_ledger, &fixture.builder, &layout, 0) == ok);
    /* Another LP's VMCB, or LP 0's VMCB for LP 1, is refused. */
    REQUIRE(lapisid_vmcb_check_ownership(&page_ledger, &fixture.builder, &layout, 1) == audit);
    wrong = layout;
    wrong.vmcb_pa = UINT64_C(0x0800a000);
    REQUIRE(lapisid_vmcb_check_ownership(&page_ledger, &fixture.builder, &wrong, 1) == ok);
    REQUIRE(lapisid_vmcb_check_ownership(&page_ledger, &fixture.builder, &wrong, 0) == audit);
    /* nCR3 must be the root table, not another table page. */
    wrong = layout;
    wrong.nested_cr3_pa = UINT64_C(0x08001000);
    REQUIRE(lapisid_vmcb_check_ownership(&page_ledger, &fixture.builder, &wrong, 0) == audit);
    /* The VMCB on the host save area, a free page, unprotected memory, or
     * unaligned. */
    wrong = layout;
    wrong.vmcb_pa = UINT64_C(0x0800b000);
    REQUIRE(lapisid_vmcb_check_ownership(&page_ledger, &fixture.builder, &wrong, 0) == audit);
    wrong.vmcb_pa = UINT64_C(0x0800c000);
    REQUIRE(lapisid_vmcb_check_ownership(&page_ledger, &fixture.builder, &wrong, 0) == audit);
    wrong.vmcb_pa = UINT64_C(0x10000000);
    REQUIRE(lapisid_vmcb_check_ownership(&page_ledger, &fixture.builder, &wrong, 0) == audit);
    wrong.vmcb_pa = UINT64_C(0x08009800);
    REQUIRE(lapisid_vmcb_check_ownership(&page_ledger, &fixture.builder, &wrong, 0) == invalid);
    /* Alignment is judged before ownership, whatever else is wrong: an
     * unaligned address is INVALID_ARGUMENT even with nCR3 off the root or
     * for an LP that owns no VMCB here. */
    wrong.nested_cr3_pa = UINT64_C(0x08001000);
    REQUIRE(lapisid_vmcb_check_ownership(&page_ledger, &fixture.builder, &wrong, 0) == invalid);
    wrong = layout;
    wrong.nested_cr3_pa += UINT64_C(0x800);
    REQUIRE(lapisid_vmcb_check_ownership(&page_ledger, &fixture.builder, &wrong, 0) == invalid);
    wrong.nested_cr3_pa = layout.nested_cr3_pa | UINT64_C(0x8);
    REQUIRE(lapisid_vmcb_check_ownership(&page_ledger, &fixture.builder, &wrong, 0) == invalid);
    wrong = layout;
    wrong.msrpm_pa += UINT64_C(0x800);
    REQUIRE(lapisid_vmcb_check_ownership(&page_ledger, &fixture.builder, &wrong, 1) == invalid);
    wrong = layout;
    wrong.iopm_pa += UINT64_C(0x10);
    REQUIRE(lapisid_vmcb_check_ownership(&page_ledger, &fixture.builder, &wrong, 1) == invalid);
    /* The maps must start at their claims: the MSRPM's second page, the
     * IOPM pointing at the MSRPM, the MSRPM pointing at the IOPM. */
    wrong = layout;
    wrong.msrpm_pa = UINT64_C(0x08005000);
    REQUIRE(lapisid_vmcb_check_ownership(&page_ledger, &fixture.builder, &wrong, 0) == audit);
    wrong = layout;
    wrong.iopm_pa = UINT64_C(0x08004000);
    REQUIRE(lapisid_vmcb_check_ownership(&page_ledger, &fixture.builder, &wrong, 0) == audit);
    wrong = layout;
    wrong.msrpm_pa = UINT64_C(0x08006000);
    REQUIRE(lapisid_vmcb_check_ownership(&page_ledger, &fixture.builder, &wrong, 0) == audit);
    /* After the MSRPM is released the layout is no longer backed. */
    REQUIRE(lapisid_page_ledger_release(&page_ledger, UINT64_C(0x08004000),
            LAPISID_PAGE_MSR_PERMISSION_MAP, shared) == ok);
    REQUIRE(lapisid_vmcb_check_ownership(&page_ledger, &fixture.builder, &layout, 0) == audit);
    REQUIRE(lapisid_page_ledger_claim(&page_ledger, UINT64_C(0x08004000), 2,
            LAPISID_PAGE_MSR_PERMISSION_MAP, shared) == ok);
    REQUIRE(lapisid_vmcb_check_ownership(&page_ledger, &fixture.builder, &layout, 0) == ok);
    /* check_ownership audits the whole ledger, claim limits included: a
     * second VMCB for LP 1, written behind the API, refuses LP 0's layout
     * too, though LP 0's own claims are intact. */
    ledger_snapshot();
    ledger_records[12].owner = LAPISID_PAGE_CONTROL_PAGE;
    ledger_records[12].claim_pages = 1;
    ledger_records[12].logical_processor_index = 1;
    REQUIRE(lapisid_page_ledger_check_claim(&page_ledger, UINT64_C(0x08009000),
            LAPISID_PAGE_CONTROL_PAGE, 0, 1) == ok);
    REQUIRE(lapisid_page_ledger_audit(&page_ledger) == audit);
    REQUIRE(lapisid_vmcb_check_ownership(&page_ledger, &fixture.builder, &layout, 0) == audit);
    /* Alignment is still judged first: with that ledger an unaligned nCR3,
     * MSRPM, IOPM or VMCB is INVALID_ARGUMENT. */
    wrong = layout;
    wrong.nested_cr3_pa += UINT64_C(0x800);
    REQUIRE(lapisid_vmcb_check_ownership(&page_ledger, &fixture.builder, &wrong, 0) == invalid);
    wrong = layout;
    wrong.msrpm_pa += UINT64_C(0x800);
    REQUIRE(lapisid_vmcb_check_ownership(&page_ledger, &fixture.builder, &wrong, 0) == invalid);
    wrong = layout;
    wrong.vmcb_pa += UINT64_C(0x800);
    REQUIRE(lapisid_vmcb_check_ownership(&page_ledger, &fixture.builder, &wrong, 0) == invalid);
    wrong = layout;
    wrong.iopm_pa += UINT64_C(0x10);
    REQUIRE(lapisid_vmcb_check_ownership(&page_ledger, &fixture.builder, &wrong, 0) == invalid);
    ledger_restore();
    REQUIRE(lapisid_vmcb_check_ownership(&page_ledger, &fixture.builder, &layout, 0) == ok);
    /* A builder that is not bound to the ledger fails first, after the
     * alignment check. */
    REQUIRE(setup_owned_translation(&other, LAPISID_BACKEND_SVM, 1) == ok);
    REQUIRE(lapisid_vmcb_check_ownership(&page_ledger, &other.builder, &layout, 0) == audit);
    wrong = layout;
    wrong.iopm_pa += UINT64_C(0x10);
    REQUIRE(lapisid_vmcb_check_ownership(&page_ledger, &other.builder, &wrong, 0) == invalid);
    wrong = layout;
    wrong.nested_cr3_pa |= UINT64_C(0x8);
    REQUIRE(lapisid_vmcb_check_ownership(&page_ledger, &other.builder, &wrong, 0) == invalid);
    /* A VMX ledger and builder are bound to each other but are not SVM. */
    REQUIRE(setup_owned_translation(&other, LAPISID_BACKEND_VMX, 0) == ok);
    REQUIRE(owned_ledger_setup(&other, LAPISID_BACKEND_VMX) == ok);
    REQUIRE(lapisid_page_ledger_check_translation(&page_ledger, &other.builder) == ok);
    REQUIRE(lapisid_vmcb_check_ownership(&page_ledger, &other.builder, &layout, 0) == audit);
    /* Even with SVM-sized maps and a VMCB written into its records behind
     * the API, a VMX ledger is refused: under the VMX rules those records
     * do not decode, so check_claim and the audit refuse them as well. */
    ledger_records[4].owner = LAPISID_PAGE_MSR_PERMISSION_MAP;
    ledger_records[4].claim_pages = 2;
    ledger_records[5].owner = LAPISID_PAGE_MSR_PERMISSION_MAP;
    ledger_records[6].owner = LAPISID_PAGE_IO_PERMISSION_MAP;
    ledger_records[6].claim_pages = 3;
    ledger_records[7].owner = LAPISID_PAGE_IO_PERMISSION_MAP;
    ledger_records[8].owner = LAPISID_PAGE_IO_PERMISSION_MAP;
    ledger_records[9].owner = LAPISID_PAGE_CONTROL_PAGE;
    ledger_records[9].claim_pages = 1;
    ledger_records[9].logical_processor_index = 0;
    REQUIRE(lapisid_page_ledger_check_claim(&page_ledger, UINT64_C(0x08004000),
            LAPISID_PAGE_MSR_PERMISSION_MAP, shared, 2) == audit);
    REQUIRE(lapisid_page_ledger_audit(&page_ledger) == audit);
    REQUIRE(lapisid_vmcb_check_ownership(&page_ledger, &other.builder, &layout, 0) == audit);
    REQUIRE(lapisid_vmcb_check_ownership((const lapisid_page_ledger *)0,
            &fixture.builder, &layout, 0) == invalid);
    REQUIRE(lapisid_vmcb_check_ownership(&page_ledger,
            (const lapisid_translation_builder *)0, &layout, 0) == invalid);
    REQUIRE(lapisid_vmcb_check_ownership(&page_ledger, &fixture.builder,
            (const lapisid_vmcb_control_layout *)0, 0) == invalid);

    /* Memory encryption with the C-bit at 47, which the gate accepts
     * (physical width 48, reduction 5, effective width 43; Fn8000_001F_EBX
     * 16Fh). The C-bit may be a physical address bit, and entries with it
     * set and clear map the same physical page (APM Vol. 2 sections 7.10.4,
     * 7.10.6 and 7.10.8), so 800008009000h is LP 0's VMCB page. The builder
     * compares whole addresses with its ranges and maps it; a ledger at the
     * effective width refuses it. Without memory encryption the ledger
     * spans 48 bits, bit 47 is an address bit, and the page lies outside
     * the ranges, as long as SYSCFG keeps memory encryption off (vmcb.h
     * requires the runtime to intercept SYSCFG writes). */
    REQUIRE(setup_owned_translation(&fixture, LAPISID_BACKEND_SVM, 0) == ok);
    REQUIRE(owned_vmcb_ledger_setup(&fixture, 43) == ok);
    REQUIRE(lapisid_vmcb_check_ownership(&page_ledger, &fixture.builder, &layout, 0) == ok);
    REQUIRE(lapisid_translation_builder_map_4k(&fixture.builder, 0,
            UINT64_C(0x0000800008009000), LAPISID_MEMORY_READ | LAPISID_MEMORY_WRITE,
            6, 0) == ok);
    REQUIRE(lapisid_translation_builder_audit(&fixture.builder) == ok);
    REQUIRE(lapisid_page_ledger_audit(&page_ledger) == ok);
    REQUIRE(lapisid_page_ledger_check_translation(&page_ledger, &fixture.builder) == audit);
    REQUIRE(lapisid_vmcb_check_ownership(&page_ledger, &fixture.builder, &layout, 0) == audit);
    REQUIRE(owned_vmcb_ledger_setup(&fixture, 48) == ok);
    REQUIRE(lapisid_page_ledger_check_translation(&page_ledger, &fixture.builder) == ok);
    REQUIRE(lapisid_vmcb_check_ownership(&page_ledger, &fixture.builder, &layout, 0) == ok);
    /* At 43 bits the highest page below 2^43 passes and 2^43 itself does
     * not, and an older mapping at 2^43 is still refused after a newer
     * in-width one. */
    REQUIRE(setup_owned_translation(&fixture, LAPISID_BACKEND_SVM, 0) == ok);
    REQUIRE(owned_vmcb_ledger_setup(&fixture, 43) == ok);
    REQUIRE(lapisid_translation_builder_map_4k(&fixture.builder, 0,
            UINT64_C(0x000007fffffff000), LAPISID_MEMORY_READ, 6, 0) == ok);
    REQUIRE(lapisid_page_ledger_check_translation(&page_ledger, &fixture.builder) == ok);
    REQUIRE(lapisid_translation_builder_map_4k(&fixture.builder, UINT64_C(0x1000),
            UINT64_C(0x0000080000000000), LAPISID_MEMORY_READ, 6, 0) == ok);
    REQUIRE(lapisid_page_ledger_check_translation(&page_ledger, &fixture.builder) == audit);
    REQUIRE(lapisid_translation_builder_map_4k(&fixture.builder, UINT64_C(0x2000),
            UINT64_C(0x000007ffffffe000), LAPISID_MEMORY_READ, 6, 0) == ok);
    REQUIRE(lapisid_page_ledger_check_translation(&page_ledger, &fixture.builder) == audit);
    REQUIRE(lapisid_vmcb_check_ownership(&page_ledger, &fixture.builder, &layout, 0) == audit);
    /* In a log of six mappings, one at 2^43 is refused at every position,
     * with in-width mappings before and after it; the six in-width
     * mappings alone pass. */
    for (position = 0; position <= 6u; ++position) {
        REQUIRE(setup_owned_translation(&fixture, LAPISID_BACKEND_SVM, 0) == ok);
        REQUIRE(owned_vmcb_ledger_setup(&fixture, 43) == ok);
        for (entry = 0; entry < 6u; ++entry) {
            REQUIRE(lapisid_translation_builder_map_4k(&fixture.builder,
                    UINT64_C(0x1000) * entry, entry == position ?
                    UINT64_C(0x0000080000000000) :
                    UINT64_C(0x000007fffffff000) - UINT64_C(0x1000) * entry,
                    LAPISID_MEMORY_READ, 6, 0) == ok);
        }
        REQUIRE(lapisid_page_ledger_check_translation(&page_ledger,
                &fixture.builder) == (position < 6u ? audit : ok));
    }
    /* The width check binds VMX ledgers too: at 46 bits the highest page
     * below 2^46 passes and 2^46 does not. */
    REQUIRE(setup_owned_translation(&fixture, LAPISID_BACKEND_VMX, 0) == ok);
    REQUIRE(owned_ledger_setup_bits(&fixture, LAPISID_BACKEND_VMX, 46) == ok);
    REQUIRE(lapisid_translation_builder_map_4k(&fixture.builder, 0,
            UINT64_C(0x00003ffffffff000), LAPISID_MEMORY_READ, 6, 0) == ok);
    REQUIRE(lapisid_page_ledger_check_translation(&page_ledger, &fixture.builder) == ok);
    REQUIRE(lapisid_translation_builder_map_4k(&fixture.builder, UINT64_C(0x1000),
            UINT64_C(0x0000400000000000), LAPISID_MEMORY_READ, 6, 0) == ok);
    REQUIRE(lapisid_page_ledger_check_translation(&page_ledger, &fixture.builder) == audit);
    return 0;
}

/* Design B nested address space (npt_space.h). A synthetic platform, no
 * host data. Protected range A, 256 pages at 128 MiB inside guest RAM,
 * holds the pool (table i at 08000000h + i * 1000h), the VMCBs of LP 0 and
 * LP 1 (08020000h, 08021000h), the MSRPM (08030000h) and the IOPM
 * (08032000h); range B, 16 pages at 64 GiB, lies outside every region.
 * The regions need exactly 16 tables and contain every leaf form:
 * 4-KByte and 2-MByte leaves, all eight PAT indexes, read-only,
 * read-execute, read-write and audited read-write-execute memory, a
 * 2-MByte block split by a protected range, by two regions with equal
 * attributes (an MTRR boundary) and by two PAT indexes, 2 GBytes of 2-MByte
 * leaves at 512 GiB, and the last 2 MBytes below 2^48. */
#define NPT_TEST_TABLES 24u
#define NPT_TEST_REGIONS 15u
#define NPT_TEST_RECORDS 272u
#define NPT_TEST_NEEDED 16u
#define NPT_TEST_POOL_PA UINT64_C(0x08000000)
#define NPT_TEST_NX UINT64_C(0x8000000000000000)
#define NPT_TEST_SENTINEL UINT64_C(0x5a5a5a5a5a5a5a5a)

static const lapisid_npt_region npt_region_list[NPT_TEST_REGIONS] = {
    {UINT64_C(0x000000000000), UINT64_C(0x0009f000), 7, 0, 1, {0, 0, 0, 0, 0}},
    {UINT64_C(0x000000100000), UINT64_C(0x0ff00000), 3, 0, 0, {0, 0, 0, 0, 0}},
    {UINT64_C(0x000020000000), UINT64_C(0x00100000), 3, 0, 0, {0, 0, 0, 0, 0}},
    {UINT64_C(0x000020100000), UINT64_C(0x00100000), 3, 0, 0, {0, 0, 0, 0, 0}},
    {UINT64_C(0x000030000000), UINT64_C(0x00100000), 3, 0, 0, {0, 0, 0, 0, 0}},
    {UINT64_C(0x000030100000), UINT64_C(0x00100000), 3, 1, 0, {0, 0, 0, 0, 0}},
    {UINT64_C(0x000040000000), UINT64_C(0x00200000), 1, 5, 0, {0, 0, 0, 0, 0}},
    {UINT64_C(0x000040200000), UINT64_C(0x00200000), 5, 7, 0, {0, 0, 0, 0, 0}},
    {UINT64_C(0x000040400000), UINT64_C(0x00001000), 3, 4, 0, {0, 0, 0, 0, 0}},
    {UINT64_C(0x000040401000), UINT64_C(0x00001000), 3, 6, 0, {0, 0, 0, 0, 0}},
    {UINT64_C(0x000040402000), UINT64_C(0x00001000), 3, 2, 0, {0, 0, 0, 0, 0}},
    {UINT64_C(0x000040600000), UINT64_C(0x00200000), 7, 0, 1, {0, 0, 0, 0, 0}},
    {UINT64_C(0x0000fec00000), UINT64_C(0x00001000), 3, 3, 0, {0, 0, 0, 0, 0}},
    {UINT64_C(0x008000000000), UINT64_C(0x80000000), 3, 3, 0, {0, 0, 0, 0, 0}},
    {UINT64_C(0xffffffe00000), UINT64_C(0x00200000), 3, 0, 0, {0, 0, 0, 0, 0}}
};

/* Room for the launch test's pool (LAUNCH_TEST_POOL), the largest. */
#define NPT_TEST_POOL_CAPACITY 32u
static lapisid_translation_table npt_tables[NPT_TEST_POOL_CAPACITY];
static lapisid_translation_table npt_tables_before[NPT_TEST_POOL_CAPACITY];
static lapisid_table_location npt_pool[NPT_TEST_POOL_CAPACITY];
static lapisid_npt_region npt_regions[LAPISID_NPT_MAX_REGIONS + 1u];
static lapisid_page_record npt_records[NPT_TEST_RECORDS];
static lapisid_page_record npt_other_records[NPT_TEST_RECORDS];
static lapisid_page_ledger npt_ledger;
static lapisid_page_ledger npt_other_ledger;
static lapisid_npt_space npt_test_space;
static unsigned char npt_space_before[sizeof(lapisid_npt_space)];

/* Range A and a range B at b_base of b_size bytes, at the given width, for
 * two LPs, with table_claims one-page table claims from 08000000h on and,
 * for SVM, the VMCBs, MSRPM and IOPM. */
static lapisid_status npt_ledger_setup_ranges(lapisid_page_ledger *ledger,
    lapisid_page_record *records, lapisid_backend backend, uint32_t bits,
    uint32_t table_claims, uint64_t b_base, uint64_t b_size)
{
    const uint32_t shared = LAPISID_LP_INDEX_UNKNOWN;
    lapisid_protected_range ranges[2];
    lapisid_status status;
    uint32_t i;
    ranges[0].base = NPT_TEST_POOL_PA;
    ranges[0].size = UINT64_C(0x00100000);
    ranges[1].base = b_base;
    ranges[1].size = b_size;
    memset(ledger, 0, sizeof(*ledger));
    memset(records, 0x5a, sizeof(*records) * NPT_TEST_RECORDS);
    status = lapisid_page_ledger_initialize(ranges, 2, backend, bits, 2,
        records, NPT_TEST_RECORDS, ledger);
    for (i = 0; status == LAPISID_STATUS_OK && i < table_claims; ++i)
        status = lapisid_page_ledger_claim(ledger,
            NPT_TEST_POOL_PA + UINT64_C(0x1000) * i, 1,
            LAPISID_PAGE_TRANSLATION_TABLE, shared);
    if (backend != LAPISID_BACKEND_SVM)
        return status;
    if (status == LAPISID_STATUS_OK)
        status = lapisid_page_ledger_claim(ledger, UINT64_C(0x08020000), 1,
            LAPISID_PAGE_CONTROL_PAGE, 0);
    if (status == LAPISID_STATUS_OK)
        status = lapisid_page_ledger_claim(ledger, UINT64_C(0x08021000), 1,
            LAPISID_PAGE_CONTROL_PAGE, 1);
    if (status == LAPISID_STATUS_OK)
        status = lapisid_page_ledger_claim(ledger, UINT64_C(0x08030000), 2,
            LAPISID_PAGE_MSR_PERMISSION_MAP, shared);
    if (status == LAPISID_STATUS_OK)
        status = lapisid_page_ledger_claim(ledger, UINT64_C(0x08032000), 3,
            LAPISID_PAGE_IO_PERMISSION_MAP, shared);
    return status;
}

/* Ranges A and B as the fixture has them: range B is 16 pages at 64 GiB. */
static lapisid_status npt_ledger_setup(lapisid_page_ledger *ledger,
    lapisid_page_record *records, lapisid_backend backend, uint32_t bits,
    uint32_t table_claims)
{
    return npt_ledger_setup_ranges(ledger, records, backend, bits,
        table_claims, UINT64_C(0x1000000000), UINT64_C(0x00010000));
}

/* Pool entry i names table i at 08000000h + i * 1000h; every table holds
 * stale bytes that build must overwrite. */
static void npt_pool_setup(void)
{
    uint32_t i;
    for (i = 0; i < NPT_TEST_POOL_CAPACITY; ++i) {
        npt_pool[i].table = &npt_tables[i];
        npt_pool[i].physical_address = NPT_TEST_POOL_PA + UINT64_C(0x1000) * i;
    }
    memset(npt_tables, 0xa5, sizeof(npt_tables));
}

static void npt_regions_setup(void)
{
    memset(npt_regions, 0, sizeof(npt_regions));
    memcpy(npt_regions, npt_region_list, sizeof(npt_region_list));
}

/* The gate's captures of count LPs of the lab model, every one changed by
 * eax as its Fn8000_0008_EAX unless eax is 0 and by syscfg as its SYSCFG,
 * and the capability the gate gives for them. */
static int npt_gate_capability(uint32_t count, uint32_t eax, uint64_t syscfg,
                               lapisid_svm_capability *capability)
{
    uint32_t i;
    svm_test_profile();
    svm_test_captures(count);
    for (i = 0; i < count; ++i) {
        if (eax != 0)
            svm_captures[i].address_leaf.eax = eax;
        svm_captures[i].syscfg = syscfg;
    }
    REQUIRE(svm_gate_passes(count, capability) == 0);
    REQUIRE(capability->logical_processor_count == count);
    return 0;
}

/* The gate's capabilities for two LPs of the lab model, the NPT fixture's
 * LP count, which the ledger must share (effective width 48, first flush
 * 03h; legacy: the same without FlushByAsid). */
static int npt_test_capabilities(lapisid_svm_capability *capability,
                                 lapisid_svm_capability *legacy)
{
    REQUIRE(npt_gate_capability(2, 0, 0, capability) == 0);
    REQUIRE(capability->npt_change_tlb_control == 0x03 &&
            capability->effective_physical_address_bits == 48 &&
            capability->guest_physical_address_bits == 48);
    svm_captures[0].svm_leaf.edx &= ~LAPISID_SVM_EDX_FLUSH_BY_ASID;
    svm_captures[1].svm_leaf.edx &= ~LAPISID_SVM_EDX_FLUSH_BY_ASID;
    REQUIRE(svm_gate_passes(2, legacy) == 0);
    REQUIRE(legacy->npt_change_tlb_control == 0x01 &&
            legacy->logical_processor_count == 2);
    return 0;
}

/* The two-LP capabilities above, the fixture regions, a stale pool and an
 * SVM ledger at 48 bits for two LPs with table_claims table pages. */
static int npt_fixture(uint32_t table_claims,
                       lapisid_svm_capability *capability,
                       lapisid_svm_capability *legacy)
{
    REQUIRE(npt_test_capabilities(capability, legacy) == 0);
    REQUIRE(npt_ledger_setup(&npt_ledger, npt_records, LAPISID_BACKEND_SVM,
            48, table_claims) == LAPISID_STATUS_OK);
    npt_regions_setup();
    npt_pool_setup();
    return 0;
}

static int npt_build_fixture(uint32_t table_claims,
                             lapisid_svm_capability *capability,
                             lapisid_svm_capability *legacy)
{
    REQUIRE(npt_fixture(table_claims, capability, legacy) == 0);
    REQUIRE(lapisid_npt_space_build(capability, &npt_ledger, npt_regions,
            NPT_TEST_REGIONS, npt_pool, table_claims, &npt_test_space) ==
            LAPISID_STATUS_OK);
    return 0;
}

static uint64_t npt_table_entry(uint32_t table)
{
    return (NPT_TEST_POOL_PA + UINT64_C(0x1000) * table) | UINT64_C(0x27);
}

/* Slot i of pool table t in the fixture's space, written out by hand from
 * the region list, not computed the way the builder computes it. Table
 * entries: address | 27h (P, R/W, U/S, A). Leaves: address | 25h (P, U/S,
 * A); R/W and D (42h) when writable; NX (bit 63) unless executable; PS
 * (80h) at the PD level; PWT 08h, PCD 10h, PAT 80h in a PTE or 1000h in a
 * 2-MByte PDE (APM Vol. 2 Figures 5-20 to 5-23 and 5-29). Depth-first pool
 * order: PML4 0; PDPT 1 (0..512 GiB) with PD 2 (GiB 0; PTs 3 to 6), PD 7
 * (GiB 1; PT 8) and PD 9 (GiB 3; PT 10); PDPT 11 (512 GiB..1 TiB; PDs 12
 * and 13); PDPT 14 (the last 512 GiB; PD 15). */
static uint64_t npt_expected_entry(uint32_t t, uint32_t i)
{
    const uint64_t page = UINT64_C(0x1000) * i;
    const uint64_t large = UINT64_C(0x200000) * i;
    const uint64_t nx = NPT_TEST_NX;
    switch (t) {
    case 0:
        return i == 0 ? npt_table_entry(1) : i == 1 ? npt_table_entry(11) :
            i == 511 ? npt_table_entry(14) : 0;
    case 1:
        return i == 0 ? npt_table_entry(2) : i == 1 ? npt_table_entry(7) :
            i == 3 ? npt_table_entry(9) : 0;
    case 2: /* 2-MByte RW leaves of the RAM region, four page tables */
        if (i == 0)
            return npt_table_entry(3);
        if (i == 64)
            return npt_table_entry(4);
        if (i == 256)
            return npt_table_entry(5);
        if (i == 384)
            return npt_table_entry(6);
        return i < 128 ? (large | 0xe7 | nx) : 0;
    case 3: /* RWX below 9F000h, a hole, then RW from 1 MiB */
        if (i < 0x9f)
            return page | 0x67;
        return i >= 0x100 ? (page | 0x67 | nx) : 0;
    case 4: /* range A's 256 pages are not present */
        return i < 0x100 ? 0 : ((UINT64_C(0x08000000) + page) | 0x67 | nx);
    case 5: /* two regions with equal attributes */
        return (UINT64_C(0x20000000) + page) | 0x67 | nx;
    case 6: /* PAT index 0, then PAT index 1 (PWT) */
        return (UINT64_C(0x30000000) + page) | (i < 256 ? 0x67 : 0x6f) | nx;
    case 7:
        if (i == 0) /* read-only, PAT index 5 */
            return UINT64_C(0x40000000) | 0x10ad | nx;
        if (i == 1) /* read-execute, PAT index 7 */
            return UINT64_C(0x40200000) | 0x10bd;
        if (i == 2)
            return npt_table_entry(8);
        return i == 3 ? (UINT64_C(0x40600000) | 0xe7) : 0; /* RWX */
    case 8: /* PAT indexes 4, 6 and 2 on 4-KByte pages */
        if (i == 0)
            return UINT64_C(0x40400000) | 0xe7 | nx;
        if (i == 1)
            return UINT64_C(0x40401000) | 0xf7 | nx;
        return i == 2 ? (UINT64_C(0x40402000) | 0x77 | nx) : 0;
    case 9:
        return i == 502 ? npt_table_entry(10) : 0;
    case 10: /* PAT index 3 */
        return i == 0 ? (UINT64_C(0xfec00000) | 0x7f | nx) : 0;
    case 11:
        return i == 0 ? npt_table_entry(12) :
            i == 1 ? npt_table_entry(13) : 0;
    case 12:
        return (UINT64_C(0x8000000000) + large) | 0xff | nx;
    case 13:
        return (UINT64_C(0x8040000000) + large) | 0xff | nx;
    case 14:
        return i == 511 ? npt_table_entry(15) : 0;
    case 15:
        return i == 511 ? (UINT64_C(0xffffffe00000) | 0xe7 | nx) : 0;
    default:
        return 0;
    }
}

/* What an access to the page at gpa must do, from the first region_count
 * fixture regions and the two ranges alone: OK at the same address, or
 * AUDIT_REQUIRED. */
static lapisid_status npt_expected_access(uint64_t gpa, uint32_t region_count,
                                          lapisid_memory_access access)
{
    uint32_t r;
    if ((gpa >= UINT64_C(0x08000000) && gpa < UINT64_C(0x08100000)) ||
        (gpa >= UINT64_C(0x1000000000) && gpa < UINT64_C(0x1000010000)))
        return LAPISID_STATUS_AUDIT_REQUIRED;
    for (r = 0; r < region_count; ++r) {
        const lapisid_npt_region *region = &npt_region_list[r];
        if (gpa >= region->base && gpa - region->base < region->size)
            return (region->permissions & (uint8_t)access) != 0 ?
                LAPISID_STATUS_OK : LAPISID_STATUS_AUDIT_REQUIRED;
    }
    return LAPISID_STATUS_AUDIT_REQUIRED;
}

static int npt_lookup_is(const lapisid_npt_space *space, uint64_t gpa,
                         lapisid_memory_access access, lapisid_status status,
                         uint64_t spa)
{
    uint64_t found = NPT_TEST_SENTINEL;
    REQUIRE(lapisid_npt_space_lookup(space, gpa, access, &found) == status);
    REQUIRE(found == (status == LAPISID_STATUS_OK ? spa : NPT_TEST_SENTINEL));
    return 0;
}

static int npt_probe(const lapisid_npt_space *space, uint64_t gpa,
                     uint32_t region_count)
{
    static const lapisid_memory_access accesses[3] = {
        LAPISID_MEMORY_READ, LAPISID_MEMORY_WRITE, LAPISID_MEMORY_EXECUTE
    };
    uint32_t a;
    for (a = 0; a < 3u; ++a)
        REQUIRE(npt_lookup_is(space, gpa, accesses[a],
                npt_expected_access(gpa, region_count, accesses[a]), gpa) == 0);
    return 0;
}

static int npt_probe_range(const lapisid_npt_space *space, uint64_t first,
                           uint64_t end, uint32_t region_count)
{
    uint64_t gpa;
    for (gpa = first; gpa < end; gpa += UINT64_C(0x1000))
        REQUIRE(npt_probe(space, gpa, region_count) == 0);
    return 0;
}

/* build fails with status and writes nothing: every pool table and every
 * byte of *space keep their contents. */
static int npt_build_fails(const lapisid_svm_capability *capability,
    const lapisid_page_ledger *ledger, const lapisid_npt_region *regions,
    uint32_t region_count, lapisid_table_location *pool, uint32_t capacity,
    lapisid_npt_space *space, lapisid_status status)
{
    memcpy(npt_space_before, space, sizeof(npt_space_before));
    memcpy(npt_tables_before, npt_tables, sizeof(npt_tables_before));
    REQUIRE(lapisid_npt_space_build(capability, ledger, regions, region_count,
            pool, capacity, space) == status);
    REQUIRE(memcmp(npt_space_before, space, sizeof(npt_space_before)) == 0);
    REQUIRE(memcmp(npt_tables_before, npt_tables, sizeof(npt_tables)) == 0);
    return 0;
}

static int npt_required_fails(const lapisid_svm_capability *capability,
    const lapisid_page_ledger *ledger, const lapisid_npt_region *regions,
    uint32_t region_count, lapisid_status status)
{
    uint32_t count = UINT32_C(0x5a5a5a5a);
    REQUIRE(lapisid_npt_space_required_tables(capability, ledger, regions,
            region_count, &count) == status);
    REQUIRE(count == UINT32_C(0x5a5a5a5a));
    return 0;
}

/* required_tables and build refuse the common inputs with status. */
static int npt_inputs_fail(const lapisid_svm_capability *capability,
    const lapisid_page_ledger *ledger, const lapisid_npt_region *regions,
    uint32_t region_count, lapisid_status status)
{
    REQUIRE(npt_required_fails(capability, ledger, regions, region_count,
            status) == 0);
    REQUIRE(npt_build_fails(capability, ledger, regions, region_count,
            npt_pool, NPT_TEST_NEEDED, &npt_test_space, status) == 0);
    return 0;
}

static int npt_required_is(const lapisid_svm_capability *capability,
    const lapisid_page_ledger *ledger, uint32_t region_count, uint32_t tables)
{
    uint32_t count = 0;
    REQUIRE(lapisid_npt_space_required_tables(capability, ledger, npt_regions,
            region_count, &count) == LAPISID_STATUS_OK);
    REQUIRE(count == tables);
    return 0;
}

static int npt_tables_are(uint32_t first, uint32_t end)
{
    uint32_t t;
    uint32_t i;
    for (t = first; t < end; ++t) {
        for (i = 0; i < LAPISID_PAGE_TABLE_ENTRY_COUNT; ++i)
            REQUIRE(npt_tables[t].entries[i] == npt_expected_entry(t, i));
    }
    return 0;
}

static int npt_tables_zero(uint32_t first, uint32_t end)
{
    uint32_t t;
    uint32_t i;
    for (t = first; t < end; ++t) {
        for (i = 0; i < LAPISID_PAGE_TABLE_ENTRY_COUNT; ++i)
            REQUIRE(npt_tables[t].entries[i] == 0);
    }
    return 0;
}

/* A pool of exactly LAPISID_NPT_MAX_POOL_TABLES entries: the fixture's
 * pool, then entries whose physical addresses go on ascending from
 * 08018000h and whose table pointers name ascending pages above every
 * object the tests pass, which no table may overlap. Those pages are not
 * memory of this program; every use fails before one would be read. */
static lapisid_table_location npt_big_pool[LAPISID_NPT_MAX_POOL_TABLES];

static uintptr_t npt_end_above(uintptr_t top, const void *object, size_t size)
{
    const uintptr_t end = (uintptr_t)object + size;
    return end > top ? end : top;
}

static int npt_big_pool_setup(const lapisid_svm_capability *capability)
{
    const uintptr_t page = 4096u;
    uintptr_t top = 0;
    uint32_t i;
    top = npt_end_above(top, npt_big_pool, sizeof(npt_big_pool));
    top = npt_end_above(top, npt_tables, sizeof(npt_tables));
    top = npt_end_above(top, npt_regions, sizeof(npt_regions));
    top = npt_end_above(top, npt_records, sizeof(npt_records));
    top = npt_end_above(top, &npt_ledger, sizeof(npt_ledger));
    top = npt_end_above(top, &npt_test_space, sizeof(npt_test_space));
    top = npt_end_above(top, capability, sizeof(*capability));
    top = (top + page - 1u) & ~(page - 1u);
    REQUIRE(top != 0 &&
            top <= UINTPTR_MAX - page * (uintptr_t)LAPISID_NPT_MAX_POOL_TABLES);
    memcpy(npt_big_pool, npt_pool, sizeof(npt_pool));
    for (i = NPT_TEST_TABLES; i < LAPISID_NPT_MAX_POOL_TABLES; ++i) {
        npt_big_pool[i].table = (lapisid_translation_table *)
            (top + page * (uintptr_t)(i - NPT_TEST_TABLES));
        npt_big_pool[i].physical_address =
            NPT_TEST_POOL_PA + UINT64_C(0x1000) * i;
    }
    return 0;
}

static int test_npt_space_build(void)
{
    static lapisid_page_record records_before[NPT_TEST_RECORDS];
    lapisid_svm_capability capability;
    lapisid_svm_capability legacy;
    lapisid_svm_capability capability_before;
    lapisid_page_ledger ledger_before_build;
    uint32_t count = 0;
    uint32_t i;
    REQUIRE(sizeof(lapisid_npt_region) == 24);
    REQUIRE(npt_fixture(NPT_TEST_NEEDED, &capability, &legacy) == 0);
    REQUIRE(lapisid_svm_capability_check(&capability) == LAPISID_STATUS_OK &&
            lapisid_svm_capability_check(&legacy) == LAPISID_STATUS_OK);
    memcpy(&capability_before, &capability, sizeof(capability_before));
    memcpy(&ledger_before_build, &npt_ledger, sizeof(ledger_before_build));
    memcpy(records_before, npt_records, sizeof(records_before));
    REQUIRE(lapisid_npt_space_required_tables(&capability, &npt_ledger,
            npt_regions, NPT_TEST_REGIONS, &count) == LAPISID_STATUS_OK);
    REQUIRE(count == NPT_TEST_NEEDED);
    REQUIRE(npt_required_is(&legacy, &npt_ledger, NPT_TEST_REGIONS,
            NPT_TEST_NEEDED) == 0);
    memset(&npt_test_space, 0xa5, sizeof(npt_test_space));
    REQUIRE(lapisid_npt_space_build(&capability, &npt_ledger, npt_regions,
            NPT_TEST_REGIONS, npt_pool, NPT_TEST_NEEDED, &npt_test_space) ==
            LAPISID_STATUS_OK);
    REQUIRE(npt_test_space.pool == npt_pool &&
            npt_test_space.regions == npt_regions &&
            npt_test_space.root_pa == NPT_TEST_POOL_PA &&
            npt_test_space.pool_capacity == NPT_TEST_NEEDED &&
            npt_test_space.table_count == NPT_TEST_NEEDED &&
            npt_test_space.region_count == NPT_TEST_REGIONS &&
            npt_test_space.protected_range_count == 2 &&
            npt_test_space.effective_physical_address_bits == 48 &&
            npt_test_space.address_bits == 48 && npt_test_space.built == 1);
    REQUIRE(npt_test_space.protected_ranges[0].base == NPT_TEST_POOL_PA &&
            npt_test_space.protected_ranges[0].size == UINT64_C(0x100000) &&
            npt_test_space.protected_ranges[1].base == UINT64_C(0x1000000000) &&
            npt_test_space.protected_ranges[1].size == UINT64_C(0x10000));
    for (i = 2; i < LAPISID_MAX_PROTECTED_RANGES; ++i)
        REQUIRE(npt_test_space.protected_ranges[i].base == 0 &&
                npt_test_space.protected_ranges[i].size == 0);
    /* Every entry of every table, against the hand-written expectation. */
    REQUIRE(npt_tables_are(0, NPT_TEST_NEEDED) == 0);
    /* No input changed, and the space passes its audit and binding. */
    REQUIRE(memcmp(&capability, &capability_before, sizeof(capability)) == 0);
    REQUIRE(memcmp(&npt_ledger, &ledger_before_build, sizeof(npt_ledger)) == 0);
    REQUIRE(memcmp(npt_records, records_before, sizeof(npt_records)) == 0);
    REQUIRE(memcmp(npt_regions, npt_region_list, sizeof(npt_region_list)) == 0);
    REQUIRE(lapisid_npt_space_audit(&npt_test_space) == LAPISID_STATUS_OK);
    REQUIRE(lapisid_npt_space_check_binding(&npt_test_space, &capability,
            &npt_ledger) == LAPISID_STATUS_OK);
    /* Deterministic: built again into the same pool, or into one of other
     * stale bytes, the tables are byte for byte the same. */
    memcpy(npt_tables_before, npt_tables, sizeof(npt_tables_before));
    REQUIRE(lapisid_npt_space_build(&capability, &npt_ledger, npt_regions,
            NPT_TEST_REGIONS, npt_pool, NPT_TEST_NEEDED, &npt_test_space) ==
            LAPISID_STATUS_OK);
    REQUIRE(memcmp(npt_tables_before, npt_tables, sizeof(npt_tables)) == 0);
    memset(npt_tables, 0x3c, sizeof(npt_tables));
    REQUIRE(lapisid_npt_space_build(&legacy, &npt_ledger, npt_regions,
            NPT_TEST_REGIONS, npt_pool, NPT_TEST_NEEDED, &npt_test_space) ==
            LAPISID_STATUS_OK);
    REQUIRE(memcmp(npt_tables_before, npt_tables,
            sizeof(npt_tables[0]) * NPT_TEST_NEEDED) == 0);
    REQUIRE(lapisid_npt_space_check_binding(&npt_test_space, &legacy,
            &npt_ledger) == LAPISID_STATUS_OK);
    /* Eight spare tables: the same tree in the first sixteen, the spare
     * ones cleared, though they held stale bytes. */
    REQUIRE(npt_build_fixture(NPT_TEST_TABLES, &capability, &legacy) == 0);
    REQUIRE(npt_test_space.table_count == NPT_TEST_NEEDED &&
            npt_test_space.pool_capacity == NPT_TEST_TABLES);
    REQUIRE(npt_tables_are(0, NPT_TEST_NEEDED) == 0);
    REQUIRE(npt_tables_zero(NPT_TEST_NEEDED, NPT_TEST_TABLES) == 0);
    REQUIRE(lapisid_npt_space_audit(&npt_test_space) == LAPISID_STATUS_OK);
    REQUIRE(lapisid_npt_space_check_binding(&npt_test_space, &capability,
            &npt_ledger) == LAPISID_STATUS_OK);
    return 0;
}

static int test_npt_space_lookup(void)
{
    lapisid_svm_capability capability;
    lapisid_svm_capability legacy;
    lapisid_npt_space copy;
    uint64_t found;
    uint64_t k;
    uint32_t r;
    REQUIRE(npt_build_fixture(NPT_TEST_NEEDED, &capability, &legacy) == 0);
    /* Literal cases first, so the oracle below is checked as well. */
    REQUIRE(npt_lookup_is(&npt_test_space, 0, LAPISID_MEMORY_EXECUTE,
            LAPISID_STATUS_OK, 0) == 0);
    REQUIRE(npt_lookup_is(&npt_test_space, UINT64_C(0x9e000),
            LAPISID_MEMORY_WRITE, LAPISID_STATUS_OK, UINT64_C(0x9e000)) == 0);
    REQUIRE(npt_lookup_is(&npt_test_space, UINT64_C(0x9f000),
            LAPISID_MEMORY_READ, LAPISID_STATUS_AUDIT_REQUIRED, 0) == 0);
    REQUIRE(npt_lookup_is(&npt_test_space, UINT64_C(0x100000),
            LAPISID_MEMORY_WRITE, LAPISID_STATUS_OK, UINT64_C(0x100000)) == 0);
    REQUIRE(npt_lookup_is(&npt_test_space, UINT64_C(0x100000),
            LAPISID_MEMORY_EXECUTE, LAPISID_STATUS_AUDIT_REQUIRED, 0) == 0);
    /* The root table, the VMCB and the IOPM are not present, so a guest
     * access to them raises NPF; the page after range A is mapped. */
    REQUIRE(npt_lookup_is(&npt_test_space, NPT_TEST_POOL_PA,
            LAPISID_MEMORY_READ, LAPISID_STATUS_AUDIT_REQUIRED, 0) == 0);
    REQUIRE(npt_lookup_is(&npt_test_space, UINT64_C(0x08020000),
            LAPISID_MEMORY_READ, LAPISID_STATUS_AUDIT_REQUIRED, 0) == 0);
    REQUIRE(npt_lookup_is(&npt_test_space, UINT64_C(0x08034000),
            LAPISID_MEMORY_WRITE, LAPISID_STATUS_AUDIT_REQUIRED, 0) == 0);
    REQUIRE(npt_lookup_is(&npt_test_space, UINT64_C(0x08100000),
            LAPISID_MEMORY_WRITE, LAPISID_STATUS_OK, UINT64_C(0x08100000)) == 0);
    REQUIRE(npt_lookup_is(&npt_test_space, UINT64_C(0x40000000),
            LAPISID_MEMORY_READ, LAPISID_STATUS_OK, UINT64_C(0x40000000)) == 0);
    REQUIRE(npt_lookup_is(&npt_test_space, UINT64_C(0x40000000),
            LAPISID_MEMORY_WRITE, LAPISID_STATUS_AUDIT_REQUIRED, 0) == 0);
    REQUIRE(npt_lookup_is(&npt_test_space, UINT64_C(0x403ff000),
            LAPISID_MEMORY_EXECUTE, LAPISID_STATUS_OK, UINT64_C(0x403ff000)) == 0);
    REQUIRE(npt_lookup_is(&npt_test_space, UINT64_C(0x403ff000),
            LAPISID_MEMORY_WRITE, LAPISID_STATUS_AUDIT_REQUIRED, 0) == 0);
    REQUIRE(npt_lookup_is(&npt_test_space, UINT64_C(0x40600000),
            LAPISID_MEMORY_EXECUTE, LAPISID_STATUS_OK, UINT64_C(0x40600000)) == 0);
    /* No local APIC page: it is in no region (npt_space.h). */
    REQUIRE(npt_lookup_is(&npt_test_space, UINT64_C(0xfee00000),
            LAPISID_MEMORY_READ, LAPISID_STATUS_AUDIT_REQUIRED, 0) == 0);
    REQUIRE(npt_lookup_is(&npt_test_space, UINT64_C(0x807ffff000),
            LAPISID_MEMORY_WRITE, LAPISID_STATUS_OK, UINT64_C(0x807ffff000)) == 0);
    REQUIRE(npt_lookup_is(&npt_test_space, UINT64_C(0x8080000000),
            LAPISID_MEMORY_READ, LAPISID_STATUS_AUDIT_REQUIRED, 0) == 0);
    REQUIRE(npt_lookup_is(&npt_test_space, UINT64_C(0xfffffffff000),
            LAPISID_MEMORY_WRITE, LAPISID_STATUS_OK, UINT64_C(0xfffffffff000)) == 0);
    REQUIRE(npt_lookup_is(&npt_test_space, UINT64_C(0xfffffffff000),
            LAPISID_MEMORY_EXECUTE, LAPISID_STATUS_AUDIT_REQUIRED, 0) == 0);
    /* Every page of the low 4 MBytes and around every split and edge. */
    REQUIRE(npt_probe_range(&npt_test_space, 0, UINT64_C(0x400000),
            NPT_TEST_REGIONS) == 0);
    REQUIRE(npt_probe_range(&npt_test_space, UINT64_C(0x07fff000),
            UINT64_C(0x08201000), NPT_TEST_REGIONS) == 0);
    REQUIRE(npt_probe_range(&npt_test_space, UINT64_C(0x0fffe000),
            UINT64_C(0x10002000), NPT_TEST_REGIONS) == 0);
    REQUIRE(npt_probe_range(&npt_test_space, UINT64_C(0x1ffff000),
            UINT64_C(0x20201000), NPT_TEST_REGIONS) == 0);
    REQUIRE(npt_probe_range(&npt_test_space, UINT64_C(0x2ffff000),
            UINT64_C(0x30201000), NPT_TEST_REGIONS) == 0);
    REQUIRE(npt_probe_range(&npt_test_space, UINT64_C(0x3ffff000),
            UINT64_C(0x40801000), NPT_TEST_REGIONS) == 0);
    REQUIRE(npt_probe_range(&npt_test_space, UINT64_C(0xfebff000),
            UINT64_C(0xfec02000), NPT_TEST_REGIONS) == 0);
    REQUIRE(npt_probe_range(&npt_test_space, UINT64_C(0x0ffffff000),
            UINT64_C(0x1000011000), NPT_TEST_REGIONS) == 0);
    /* Each region's first and last page and the pages beside them. */
    for (r = 0; r < NPT_TEST_REGIONS; ++r) {
        const lapisid_npt_region *region = &npt_region_list[r];
        const uint64_t end = region->base + region->size;
        if (region->base != 0)
            REQUIRE(npt_probe(&npt_test_space, region->base - UINT64_C(0x1000),
                    NPT_TEST_REGIONS) == 0);
        REQUIRE(npt_probe(&npt_test_space, region->base, NPT_TEST_REGIONS) == 0);
        REQUIRE(npt_probe(&npt_test_space, end - UINT64_C(0x1000),
                NPT_TEST_REGIONS) == 0);
        if (end < (UINT64_C(1) << 48))
            REQUIRE(npt_probe(&npt_test_space, end, NPT_TEST_REGIONS) == 0);
    }
    /* First and last page of every 2-MByte block of the first 2 GBytes and
     * of every GByte below 2^48: no stray mapping anywhere. */
    for (k = 0; k < 1024u; ++k) {
        REQUIRE(npt_probe(&npt_test_space, k << 21, NPT_TEST_REGIONS) == 0);
        REQUIRE(npt_probe(&npt_test_space, (k << 21) + UINT64_C(0x1ff000),
                NPT_TEST_REGIONS) == 0);
    }
    for (k = 0; k < (UINT64_C(1) << 18); ++k) {
        REQUIRE(npt_probe(&npt_test_space, k << 30, NPT_TEST_REGIONS) == 0);
        REQUIRE(npt_probe(&npt_test_space, (k << 30) + UINT64_C(0x3ffff000),
                NPT_TEST_REGIONS) == 0);
    }
    /* Arguments: no write on failure. */
    found = NPT_TEST_SENTINEL;
    REQUIRE(lapisid_npt_space_lookup(&npt_test_space, UINT64_C(1) << 48,
            LAPISID_MEMORY_READ, &found) == LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_npt_space_lookup(&npt_test_space, UINT64_C(0x100800),
            LAPISID_MEMORY_READ, &found) == LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_npt_space_lookup(&npt_test_space, UINT64_C(0x100000),
            (lapisid_memory_access)0, &found) == LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_npt_space_lookup(&npt_test_space, UINT64_C(0x100000),
            (lapisid_memory_access)3, &found) == LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_npt_space_lookup(&npt_test_space, UINT64_C(0x100000),
            (lapisid_memory_access)8, &found) == LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(found == NPT_TEST_SENTINEL);
    REQUIRE(lapisid_npt_space_lookup(&npt_test_space, UINT64_C(0x100000),
            LAPISID_MEMORY_READ, (uint64_t *)0) == LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_npt_space_lookup((const lapisid_npt_space *)0,
            UINT64_C(0x100000), LAPISID_MEMORY_READ, &found) ==
            LAPISID_STATUS_INVALID_ARGUMENT);
    copy = npt_test_space;
    copy.built = 0;
    REQUIRE(lapisid_npt_space_lookup(&copy, UINT64_C(0x100000),
            LAPISID_MEMORY_READ, &found) == LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(found == NPT_TEST_SENTINEL);
    return 0;
}

/* Changes behind the API after build: the audit refuses every one, and
 * undoing it restores OK. The lookup results are pinned too. Lookup decodes
 * only the entry formats build writes, so it is stricter than the nested
 * walker (npt_space.h): where it refuses a change, the hardware may still
 * follow it, and only the audit decides. */
static int test_npt_space_audit(void)
{
    const lapisid_status ok = LAPISID_STATUS_OK;
    const lapisid_status invalid = LAPISID_STATUS_INVALID_ARGUMENT;
    const lapisid_status audit = LAPISID_STATUS_AUDIT_REQUIRED;
    lapisid_svm_capability capability;
    lapisid_svm_capability legacy;
    lapisid_npt_space copy;
    lapisid_table_location location;
    uint64_t saved;
    uint32_t b;
    REQUIRE(npt_build_fixture(NPT_TEST_TABLES, &capability, &legacy) == 0);
    REQUIRE(lapisid_npt_space_audit(&npt_test_space) == ok);

    /* Every single-bit change of a 4-KByte RWX leaf (PT 3 slot 10h). Lookup
     * decodes a changed PWT, PCD, PAT or NX bit or address bit below 2^48
     * and refuses the rest: P, U/S or A clear, R/W without D or D without
     * R/W, bits 11:8, 51:48 and 62:52. Of those the hardware refuses only P
     * or U/S clear and bits 51:48, which are reserved at this width; it
     * follows A clear, R/W and D changes, G, AVL bits 11:9 and, with host
     * CR4.PKE clear, bits 62:52. */
    saved = npt_tables[3].entries[0x10];
    REQUIRE(saved == UINT64_C(0x10067));
    for (b = 0; b < 64u; ++b) {
        const uint64_t bit = UINT64_C(1) << b;
        npt_tables[3].entries[0x10] = saved ^ bit;
        REQUIRE(lapisid_npt_space_audit(&npt_test_space) == audit);
        if (b == 3u || b == 4u || b == 7u || b == 63u)
            REQUIRE(npt_lookup_is(&npt_test_space, UINT64_C(0x10000),
                    LAPISID_MEMORY_READ, ok, UINT64_C(0x10000)) == 0);
        else if (b >= 12u && b < 48u)
            REQUIRE(npt_lookup_is(&npt_test_space, UINT64_C(0x10000),
                    LAPISID_MEMORY_READ, ok, UINT64_C(0x10000) ^ bit) == 0);
        else
            REQUIRE(npt_lookup_is(&npt_test_space, UINT64_C(0x10000),
                    LAPISID_MEMORY_READ, audit, 0) == 0);
    }
    npt_tables[3].entries[0x10] = saved | NPT_TEST_NX;
    REQUIRE(npt_lookup_is(&npt_test_space, UINT64_C(0x10000),
            LAPISID_MEMORY_EXECUTE, audit, 0) == 0);
    npt_tables[3].entries[0x10] = saved;
    REQUIRE(lapisid_npt_space_audit(&npt_test_space) == ok);

    /* Every single-bit change of a 2-MByte RW leaf (PD 2 slot 1): bits
     * 20:13 are MBZ, and NX clear makes the block executable. With PS clear
     * lookup refuses the entry, but the hardware reads it as a table entry
     * and takes the block's first page, guest RAM at 200000h, for a page
     * table (APM Vol. 2 Figure 5-22): a guest could map any page, the pool
     * included. Only the audit sees that. */
    saved = npt_tables[2].entries[1];
    REQUIRE(saved == (UINT64_C(0x2000e7) | NPT_TEST_NX));
    for (b = 0; b < 64u; ++b) {
        const uint64_t bit = UINT64_C(1) << b;
        npt_tables[2].entries[1] = saved ^ bit;
        REQUIRE(lapisid_npt_space_audit(&npt_test_space) == audit);
        if (b == 3u || b == 4u || b == 12u || b == 63u)
            REQUIRE(npt_lookup_is(&npt_test_space, UINT64_C(0x201000),
                    LAPISID_MEMORY_READ, ok, UINT64_C(0x201000)) == 0);
        else if (b >= 21u && b < 48u)
            REQUIRE(npt_lookup_is(&npt_test_space, UINT64_C(0x201000),
                    LAPISID_MEMORY_READ, ok, UINT64_C(0x201000) ^ bit) == 0);
        else
            REQUIRE(npt_lookup_is(&npt_test_space, UINT64_C(0x201000),
                    LAPISID_MEMORY_READ, audit, 0) == 0);
    }
    npt_tables[2].entries[1] = saved & ~NPT_TEST_NX;
    REQUIRE(npt_lookup_is(&npt_test_space, UINT64_C(0x201000),
            LAPISID_MEMORY_EXECUTE, ok, UINT64_C(0x201000)) == 0);
    npt_tables[2].entries[1] = saved;
    REQUIRE(lapisid_npt_space_audit(&npt_test_space) == ok);

    /* Every single-bit change of a table entry (PML4 slot 0): lookup refuses
     * each, since a changed flag is not the form build writes and a changed
     * address names a page that is no table in use or a table the walk
     * cannot use at that level. The hardware follows R/W clear for reads,
     * PWT, PCD, A clear and the ignored and available bits, and with a
     * changed address reads another page as the PDPT. */
    saved = npt_tables[0].entries[0];
    REQUIRE(saved == npt_table_entry(1));
    for (b = 0; b < 64u; ++b) {
        npt_tables[0].entries[0] = saved ^ (UINT64_C(1) << b);
        REQUIRE(lapisid_npt_space_audit(&npt_test_space) == audit);
        REQUIRE(npt_lookup_is(&npt_test_space, UINT64_C(0x10000),
                LAPISID_MEMORY_READ, audit, 0) == 0);
    }
    npt_tables[0].entries[0] = saved;

    /* The not-present slot of the root table's own page (PT 4 slot 0). A
     * single bit does not decode; a whole leaf does, and would let the
     * guest write the root table: only the audit sees it. */
    REQUIRE(npt_tables[4].entries[0] == 0);
    for (b = 0; b < 64u; ++b) {
        npt_tables[4].entries[0] = UINT64_C(1) << b;
        REQUIRE(lapisid_npt_space_audit(&npt_test_space) == audit);
        REQUIRE(npt_lookup_is(&npt_test_space, NPT_TEST_POOL_PA,
                LAPISID_MEMORY_READ, audit, 0) == 0);
    }
    npt_tables[4].entries[0] = NPT_TEST_POOL_PA | UINT64_C(0x67) | NPT_TEST_NX;
    REQUIRE(npt_lookup_is(&npt_test_space, NPT_TEST_POOL_PA,
            LAPISID_MEMORY_WRITE, ok, NPT_TEST_POOL_PA) == 0);
    REQUIRE(lapisid_npt_space_audit(&npt_test_space) == audit);
    npt_tables[4].entries[0] = 0;
    /* The same for LP 1's VMCB page and for a hole below 1 MiB. */
    npt_tables[4].entries[0x21] = UINT64_C(0x08021067) | NPT_TEST_NX;
    REQUIRE(npt_lookup_is(&npt_test_space, UINT64_C(0x08021000),
            LAPISID_MEMORY_WRITE, ok, UINT64_C(0x08021000)) == 0);
    REQUIRE(lapisid_npt_space_audit(&npt_test_space) == audit);
    npt_tables[4].entries[0x21] = 0;
    npt_tables[3].entries[0x9f] = UINT64_C(0x9f067) | NPT_TEST_NX;
    REQUIRE(npt_lookup_is(&npt_test_space, UINT64_C(0x9f000),
            LAPISID_MEMORY_READ, ok, UINT64_C(0x9f000)) == 0);
    REQUIRE(lapisid_npt_space_audit(&npt_test_space) == audit);
    npt_tables[3].entries[0x9f] = 0;
    REQUIRE(lapisid_npt_space_audit(&npt_test_space) == ok);

    /* A child retargeted at another table in use, at a spare pool table and
     * at an unclaimed page; a 1-GByte leaf, which build never writes. */
    saved = npt_tables[1].entries[1];
    npt_tables[1].entries[1] = npt_table_entry(9);
    REQUIRE(lapisid_npt_space_audit(&npt_test_space) == audit);
    REQUIRE(npt_lookup_is(&npt_test_space, UINT64_C(0x40000000),
            LAPISID_MEMORY_READ, audit, 0) == 0);
    npt_tables[1].entries[1] = npt_table_entry(20);
    REQUIRE(lapisid_npt_space_audit(&npt_test_space) == audit);
    REQUIRE(npt_lookup_is(&npt_test_space, UINT64_C(0x40000000),
            LAPISID_MEMORY_READ, audit, 0) == 0);
    /* Even with a leaf in it: a spare table is no table in use. */
    npt_tables[20].entries[0] = UINT64_C(0x400000a5) | NPT_TEST_NX;
    REQUIRE(npt_lookup_is(&npt_test_space, UINT64_C(0x40000000),
            LAPISID_MEMORY_READ, audit, 0) == 0);
    npt_tables[20].entries[0] = 0;
    npt_tables[1].entries[1] = UINT64_C(0x08050027);
    REQUIRE(lapisid_npt_space_audit(&npt_test_space) == audit);
    REQUIRE(npt_lookup_is(&npt_test_space, UINT64_C(0x40000000),
            LAPISID_MEMORY_READ, audit, 0) == 0);
    /* The 1-GByte leaves have the flags of a valid writable (W = D) or
     * read-only 2-MByte leaf, so only the level PS is decoded at refuses
     * them; with A, D and PS set a PML4 entry is no leaf either. */
    npt_tables[1].entries[1] = UINT64_C(0x400000e7) | NPT_TEST_NX;
    REQUIRE(lapisid_npt_space_audit(&npt_test_space) == audit);
    REQUIRE(npt_lookup_is(&npt_test_space, UINT64_C(0x40000000),
            LAPISID_MEMORY_READ, audit, 0) == 0);
    REQUIRE(npt_lookup_is(&npt_test_space, UINT64_C(0x7fe00000),
            LAPISID_MEMORY_READ, audit, 0) == 0);
    npt_tables[1].entries[1] = UINT64_C(0x400000a5) | NPT_TEST_NX;
    REQUIRE(lapisid_npt_space_audit(&npt_test_space) == audit);
    REQUIRE(npt_lookup_is(&npt_test_space, UINT64_C(0x40000000),
            LAPISID_MEMORY_READ, audit, 0) == 0);
    npt_tables[1].entries[1] = saved;
    REQUIRE(lapisid_npt_space_audit(&npt_test_space) == ok);
    saved = npt_tables[0].entries[0];
    npt_tables[0].entries[0] = saved | UINT64_C(0xc0);
    REQUIRE(lapisid_npt_space_audit(&npt_test_space) == audit);
    REQUIRE(npt_lookup_is(&npt_test_space, UINT64_C(0x10000),
            LAPISID_MEMORY_READ, audit, 0) == 0);
    npt_tables[0].entries[0] = saved;
    REQUIRE(lapisid_npt_space_audit(&npt_test_space) == ok);

    /* A spare pool table that is no longer zero: the first spare table
     * (table_count), a middle and the last one, at even and odd entries
     * at both ends and in the middle. */
    {
        static const uint32_t spare[6][2] = {
            {NPT_TEST_NEEDED, 0}, {NPT_TEST_NEEDED, 256}, {20, 7},
            {NPT_TEST_NEEDED + 1u, 511}, {23, 0}, {23, 511}
        };
        for (b = 0; b < 6u; ++b) {
            npt_tables[spare[b][0]].entries[spare[b][1]] = NPT_TEST_NX;
            REQUIRE(lapisid_npt_space_audit(&npt_test_space) == audit);
            npt_tables[spare[b][0]].entries[spare[b][1]] = 0;
        }
    }
    npt_tables[20].entries[7] = 1;
    REQUIRE(lapisid_npt_space_audit(&npt_test_space) == audit);
    npt_tables[20].entries[7] = 0;
    REQUIRE(lapisid_npt_space_audit(&npt_test_space) == ok);

    /* The regions, which the space refers to, changed after build. */
    npt_regions[6].permissions = 3;
    REQUIRE(lapisid_npt_space_audit(&npt_test_space) == audit);
    npt_regions[6].permissions = 1;
    npt_regions[6].pat_index = 4;
    REQUIRE(lapisid_npt_space_audit(&npt_test_space) == audit);
    npt_regions[6].pat_index = 5;
    npt_regions[12].base = UINT64_C(0xfec01000);
    REQUIRE(lapisid_npt_space_audit(&npt_test_space) == audit);
    npt_regions[12].base = UINT64_C(0xfec00000);
    npt_regions[14].size = UINT64_C(0x1000);
    REQUIRE(lapisid_npt_space_audit(&npt_test_space) == audit);
    npt_regions[14].size = UINT64_C(0x200000);
    npt_regions[0].writable_executable_audited = 0;
    REQUIRE(lapisid_npt_space_audit(&npt_test_space) == audit);
    npt_regions[0].writable_executable_audited = 1;
    npt_regions[13].reserved[4] = 1;
    REQUIRE(lapisid_npt_space_audit(&npt_test_space) == audit);
    npt_regions[13].reserved[4] = 0;
    REQUIRE(memcmp(npt_regions, npt_region_list, sizeof(npt_region_list)) == 0);
    REQUIRE(lapisid_npt_space_audit(&npt_test_space) == ok);

    /* The pool array changed: two tables swapped, in order or not, an
     * unaligned spare, a spare outside every range, no table. */
    location = npt_pool[3];
    npt_pool[3].table = npt_pool[4].table;
    npt_pool[4].table = location.table;
    REQUIRE(lapisid_npt_space_audit(&npt_test_space) == audit);
    npt_pool[3].physical_address = npt_pool[4].physical_address;
    npt_pool[4].physical_address = location.physical_address;
    REQUIRE(lapisid_npt_space_audit(&npt_test_space) == audit);
    npt_pool_setup();
    REQUIRE(npt_build_fixture(NPT_TEST_TABLES, &capability, &legacy) == 0);
    location = npt_pool[3];
    npt_pool[3].table = npt_tables_before;
    REQUIRE(lapisid_npt_space_audit(&npt_test_space) == audit);
    npt_pool[3] = location;
    npt_pool[20].physical_address += UINT64_C(0x800);
    REQUIRE(lapisid_npt_space_audit(&npt_test_space) == audit);
    npt_pool[20].physical_address -= UINT64_C(0x800);
    npt_pool[23].physical_address = UINT64_C(0x09000000);
    REQUIRE(lapisid_npt_space_audit(&npt_test_space) == audit);
    npt_pool[23].physical_address = NPT_TEST_POOL_PA + UINT64_C(0x17000);
    npt_pool[5].table = (lapisid_translation_table *)0;
    REQUIRE(lapisid_npt_space_audit(&npt_test_space) == audit);
    npt_pool[5].table = &npt_tables[5];
    REQUIRE(lapisid_npt_space_audit(&npt_test_space) == ok);
    /* Spare entries changed alike, which no walk reads, so only the
     * audit's own pool rules refuse them: a spare's table pointer moved off
     * its page into zeroed memory, two spares' table pointers swapped,
     * their physical addresses swapped, and the two entries swapped. */
    npt_pool[20].table = (lapisid_translation_table *)(uintptr_t)
        ((uintptr_t)&npt_tables[20] + 8u);
    REQUIRE(lapisid_npt_space_audit(&npt_test_space) == audit);
    npt_pool[20].table = &npt_tables[20];
    location = npt_pool[20];
    npt_pool[20].table = &npt_tables[21];
    npt_pool[21].table = &npt_tables[20];
    REQUIRE(lapisid_npt_space_audit(&npt_test_space) == audit);
    npt_pool[20].table = &npt_tables[20];
    npt_pool[21].table = &npt_tables[21];
    npt_pool[20].physical_address = npt_pool[21].physical_address;
    npt_pool[21].physical_address = location.physical_address;
    REQUIRE(lapisid_npt_space_audit(&npt_test_space) == audit);
    npt_pool[20].table = &npt_tables[21];
    npt_pool[21].table = &npt_tables[20];
    REQUIRE(lapisid_npt_space_audit(&npt_test_space) == audit);
    npt_pool[21].table = &npt_tables[21];
    npt_pool[21].physical_address = npt_pool[20].physical_address;
    npt_pool[20] = location;
    REQUIRE(lapisid_npt_space_audit(&npt_test_space) == ok);

    /* The description changed: malformed is INVALID_ARGUMENT, anything
     * else that differs from what build wrote is AUDIT_REQUIRED. */
    copy = npt_test_space;
    copy.built = 0;
    REQUIRE(lapisid_npt_space_audit(&copy) == invalid);
    copy.built = 2;
    REQUIRE(lapisid_npt_space_audit(&copy) == invalid);
    copy = npt_test_space;
    copy.pool = (lapisid_table_location *)0;
    REQUIRE(lapisid_npt_space_audit(&copy) == invalid);
    copy = npt_test_space;
    copy.regions = (const lapisid_npt_region *)0;
    REQUIRE(lapisid_npt_space_audit(&copy) == invalid);
    copy = npt_test_space;
    copy.pool_capacity = 0;
    REQUIRE(lapisid_npt_space_audit(&copy) == invalid);
    copy.pool_capacity = LAPISID_NPT_MAX_POOL_TABLES + 1u;
    REQUIRE(lapisid_npt_space_audit(&copy) == invalid);
    copy = npt_test_space;
    copy.table_count = 0;
    REQUIRE(lapisid_npt_space_audit(&copy) == invalid);
    copy.table_count = NPT_TEST_TABLES + 1u;
    REQUIRE(lapisid_npt_space_audit(&copy) == invalid);
    copy.table_count = NPT_TEST_NEEDED - 1u;
    REQUIRE(lapisid_npt_space_audit(&copy) == audit);
    copy.table_count = NPT_TEST_NEEDED + 1u;
    REQUIRE(lapisid_npt_space_audit(&copy) == audit);
    copy = npt_test_space;
    copy.region_count = 0;
    REQUIRE(lapisid_npt_space_audit(&copy) == invalid);
    copy.region_count = LAPISID_NPT_MAX_REGIONS + 1u;
    REQUIRE(lapisid_npt_space_audit(&copy) == invalid);
    copy.region_count = NPT_TEST_REGIONS - 1u;
    REQUIRE(lapisid_npt_space_audit(&copy) == audit);
    copy = npt_test_space;
    copy.protected_range_count = 0;
    REQUIRE(lapisid_npt_space_audit(&copy) == invalid);
    copy.protected_range_count = LAPISID_MAX_PROTECTED_RANGES + 1u;
    REQUIRE(lapisid_npt_space_audit(&copy) == invalid);
    copy.protected_range_count = 1;
    REQUIRE(lapisid_npt_space_audit(&copy) == audit);
    copy = npt_test_space;
    copy.effective_physical_address_bits = 0;
    REQUIRE(lapisid_npt_space_audit(&copy) == invalid);
    copy.effective_physical_address_bits = 53;
    REQUIRE(lapisid_npt_space_audit(&copy) == invalid);
    copy.effective_physical_address_bits = 47;
    REQUIRE(lapisid_npt_space_audit(&copy) == invalid);
    copy = npt_test_space;
    copy.address_bits = 0;
    REQUIRE(lapisid_npt_space_audit(&copy) == invalid);
    copy.address_bits = 49;
    REQUIRE(lapisid_npt_space_audit(&copy) == invalid);
    copy.address_bits = 47;
    REQUIRE(lapisid_npt_space_audit(&copy) == audit);
    copy = npt_test_space;
    copy.root_pa = npt_pool[1].physical_address;
    REQUIRE(lapisid_npt_space_audit(&copy) == audit);
    /* A root at PA 0 is malformed: build never describes one, since the
     * VMCB refuses N_CR3 0. */
    copy.root_pa = 0;
    REQUIRE(lapisid_npt_space_audit(&copy) == invalid);
    REQUIRE(npt_lookup_is(&copy, UINT64_C(0x100000), LAPISID_MEMORY_READ,
            invalid, 0) == 0);
    /* The limits themselves are well formed: a pool of exactly
     * LAPISID_NPT_MAX_POOL_TABLES entries is judged by its entries (entry
     * 256 on lies outside every range), and sixteen ranges, fourteen of
     * them beyond every region, leave the tree as it is. */
    REQUIRE(npt_big_pool_setup(&capability) == 0);
    copy = npt_test_space;
    copy.pool = npt_big_pool;
    copy.pool_capacity = LAPISID_NPT_MAX_POOL_TABLES;
    REQUIRE(lapisid_npt_space_audit(&copy) == audit);
    copy = npt_test_space;
    copy.protected_range_count = LAPISID_MAX_PROTECTED_RANGES;
    for (b = 2; b < LAPISID_MAX_PROTECTED_RANGES; ++b) {
        copy.protected_ranges[b].base =
            UINT64_C(0x2000000000) + UINT64_C(0x2000) * b;
        copy.protected_ranges[b].size = UINT64_C(0x1000);
    }
    REQUIRE(lapisid_npt_space_audit(&copy) == ok);
    /* Ranges the tree does not depend on, beyond every region, so only the
     * audit's range rules refuse them: a third range unaligned, empty, of
     * unaligned size, at and above the width, or overlapping range B; and
     * an entry past the count with only its base set. */
    {
        static const uint64_t extra[6][2] = {
            {UINT64_C(0x2000000800), UINT64_C(0x1000)},
            {UINT64_C(0x2000000000), 0},
            {UINT64_C(0x2000000000), UINT64_C(0x800)},
            {UINT64_C(0x1000000000000), UINT64_C(0x1000)},
            {UINT64_C(0x1000000001000), UINT64_C(0x1000)},
            {UINT64_C(0x1000008000), UINT64_C(0x1000)}
        };
        for (b = 0; b < 6u; ++b) {
            copy = npt_test_space;
            copy.protected_range_count = 3;
            copy.protected_ranges[2].base = extra[b][0];
            copy.protected_ranges[2].size = extra[b][1];
            REQUIRE(lapisid_npt_space_audit(&copy) == audit);
        }
    }
    copy = npt_test_space;
    copy.protected_ranges[2].base = UINT64_C(0x2000000000);
    REQUIRE(lapisid_npt_space_audit(&copy) == audit);
    copy = npt_test_space;
    copy.protected_ranges[0].base += UINT64_C(0x1000);
    REQUIRE(lapisid_npt_space_audit(&copy) == audit);
    copy = npt_test_space;
    copy.protected_ranges[0].size -= UINT64_C(0x1000);
    REQUIRE(lapisid_npt_space_audit(&copy) == audit);
    copy = npt_test_space;
    copy.protected_ranges[0].size += UINT64_C(0x1000);
    REQUIRE(lapisid_npt_space_audit(&copy) == audit);
    copy = npt_test_space;
    copy.protected_ranges[2].size = UINT64_C(0x1000);
    REQUIRE(lapisid_npt_space_audit(&copy) == audit);
    copy = npt_test_space;
    copy.protected_ranges[0] = npt_test_space.protected_ranges[1];
    copy.protected_ranges[1] = npt_test_space.protected_ranges[0];
    REQUIRE(lapisid_npt_space_audit(&copy) == audit);
    REQUIRE(lapisid_npt_space_audit((const lapisid_npt_space *)0) == invalid);
    REQUIRE(lapisid_npt_space_audit(&npt_test_space) == ok);
    return 0;
}

static int test_npt_space_inputs(void)
{
    static union {
        lapisid_npt_space space;
        lapisid_npt_region regions[NPT_TEST_REGIONS];
    } region_alias;
    static union {
        lapisid_npt_space space;
        lapisid_table_location pool[NPT_TEST_NEEDED];
    } pool_alias;
    static union {
        lapisid_npt_space space;
        lapisid_page_ledger ledger;
    } ledger_alias;
    static union {
        lapisid_npt_space space;
        lapisid_svm_capability capability;
    } capability_alias;
    static union {
        lapisid_npt_space space;
        lapisid_page_record records[NPT_TEST_RECORDS];
    } records_alias;
    const lapisid_status invalid = LAPISID_STATUS_INVALID_ARGUMENT;
    const lapisid_status audit = LAPISID_STATUS_AUDIT_REQUIRED;
    const lapisid_status unsupported = LAPISID_STATUS_UNSUPPORTED;
    lapisid_svm_capability capability;
    lapisid_svm_capability legacy;
    lapisid_svm_capability bad;
    static lapisid_page_record records_copy[NPT_TEST_RECORDS];
    lapisid_page_ledger moved;
    lapisid_page_ledger ledger_copy;
    lapisid_table_location location;
    uint32_t i;
    REQUIRE(npt_fixture(NPT_TEST_NEEDED, &capability, &legacy) == 0);
    memset(&npt_test_space, 0xa5, sizeof(npt_test_space));

    /* NULL pointers. */
    REQUIRE(npt_inputs_fail((const lapisid_svm_capability *)0, &npt_ledger,
            npt_regions, NPT_TEST_REGIONS, invalid) == 0);
    REQUIRE(npt_inputs_fail(&capability, (const lapisid_page_ledger *)0,
            npt_regions, NPT_TEST_REGIONS, invalid) == 0);
    REQUIRE(npt_inputs_fail(&capability, &npt_ledger,
            (const lapisid_npt_region *)0, NPT_TEST_REGIONS, invalid) == 0);
    REQUIRE(lapisid_npt_space_required_tables(&capability, &npt_ledger,
            npt_regions, NPT_TEST_REGIONS, (uint32_t *)0) == invalid);
    REQUIRE(npt_build_fails(&capability, &npt_ledger, npt_regions,
            NPT_TEST_REGIONS, (lapisid_table_location *)0, NPT_TEST_NEEDED,
            &npt_test_space, invalid) == 0);
    REQUIRE(lapisid_npt_space_build(&capability, &npt_ledger, npt_regions,
            NPT_TEST_REGIONS, npt_pool, NPT_TEST_NEEDED,
            (lapisid_npt_space *)0) == invalid);

    /* A capability the gate could not produce: UNSUPPORTED before the
     * ledger and the regions are judged. */
    bad = capability;
    bad.asid_count = 1;
    REQUIRE(npt_inputs_fail(&bad, &npt_ledger, npt_regions, NPT_TEST_REGIONS,
            unsupported) == 0);
    REQUIRE(npt_inputs_fail(&bad, (const lapisid_page_ledger *)&npt_other_ledger,
            npt_regions, 0, unsupported) == 0);
    bad = capability;
    bad.npt_change_tlb_control = 0x07;
    REQUIRE(npt_inputs_fail(&bad, &npt_ledger, npt_regions, NPT_TEST_REGIONS,
            unsupported) == 0);
    bad = capability;
    bad.effective_physical_address_bits = 49;
    REQUIRE(npt_inputs_fail(&bad, &npt_ledger, npt_regions, NPT_TEST_REGIONS,
            unsupported) == 0);
    bad = capability;
    bad.guest_physical_address_bits = 0;
    REQUIRE(npt_inputs_fail(&bad, &npt_ledger, npt_regions, NPT_TEST_REGIONS,
            unsupported) == 0);

    /* The ledger: unusable is INVALID_ARGUMENT and damaged AUDIT_REQUIRED,
     * as in lapisid_page_ledger_audit; a VMX ledger, or one at a width other
     * than the capability's effective width (DOC5-03), AUDIT_REQUIRED. */
    moved = npt_ledger;
    moved.initialized = 0;
    REQUIRE(npt_inputs_fail(&capability, &moved, npt_regions, NPT_TEST_REGIONS,
            invalid) == 0);
    REQUIRE(npt_records[100].owner == LAPISID_PAGE_FREE);
    npt_records[100].owner = 9;
    REQUIRE(npt_inputs_fail(&capability, &npt_ledger, npt_regions,
            NPT_TEST_REGIONS, audit) == 0);
    npt_records[100].owner = LAPISID_PAGE_FREE;
    REQUIRE(npt_ledger_setup(&npt_other_ledger, npt_other_records,
            LAPISID_BACKEND_VMX, 48, NPT_TEST_NEEDED) == LAPISID_STATUS_OK);
    REQUIRE(npt_inputs_fail(&capability, &npt_other_ledger, npt_regions,
            NPT_TEST_REGIONS, audit) == 0);
    REQUIRE(npt_ledger_setup(&npt_other_ledger, npt_other_records,
            LAPISID_BACKEND_SVM, 47, NPT_TEST_NEEDED) == LAPISID_STATUS_OK);
    REQUIRE(npt_inputs_fail(&capability, &npt_other_ledger, npt_regions,
            NPT_TEST_REGIONS, audit) == 0);
    REQUIRE(npt_ledger_setup(&npt_other_ledger, npt_other_records,
            LAPISID_BACKEND_SVM, 52, NPT_TEST_NEEDED) == LAPISID_STATUS_OK);
    REQUIRE(npt_inputs_fail(&capability, &npt_other_ledger, npt_regions,
            NPT_TEST_REGIONS, audit) == 0);
    /* A ledger for another LP count than the capability's: the lab
     * capability of sixteen LPs with the fixture's two-LP ledger. */
    REQUIRE(npt_gate_capability(16, 0, 0, &bad) == 0);
    REQUIRE(npt_inputs_fail(&bad, &npt_ledger, npt_regions, NPT_TEST_REGIONS,
            audit) == 0);

    /* The regions. */
    REQUIRE(npt_inputs_fail(&capability, &npt_ledger, npt_regions, 0,
            invalid) == 0);
    REQUIRE(npt_inputs_fail(&capability, &npt_ledger, npt_regions,
            LAPISID_NPT_MAX_REGIONS + 1u, invalid) == 0);
    npt_regions[2].base = UINT64_C(0x20000800);
    npt_regions[2].size = UINT64_C(0x000ff800);
    REQUIRE(npt_inputs_fail(&capability, &npt_ledger, npt_regions,
            NPT_TEST_REGIONS, invalid) == 0);
    npt_regions_setup();
    npt_regions[2].size = UINT64_C(0x000ff800);
    REQUIRE(npt_inputs_fail(&capability, &npt_ledger, npt_regions,
            NPT_TEST_REGIONS, invalid) == 0);
    npt_regions[2].size = 0;
    REQUIRE(npt_inputs_fail(&capability, &npt_ledger, npt_regions,
            NPT_TEST_REGIONS, invalid) == 0);
    npt_regions[2].size = UINT64_C(0x00101000);
    REQUIRE(npt_inputs_fail(&capability, &npt_ledger, npt_regions,
            NPT_TEST_REGIONS, invalid) == 0);
    npt_regions_setup();
    npt_regions[2] = npt_region_list[3];
    npt_regions[3] = npt_region_list[2];
    REQUIRE(npt_inputs_fail(&capability, &npt_ledger, npt_regions,
            NPT_TEST_REGIONS, invalid) == 0);
    npt_regions[2] = npt_region_list[2];
    REQUIRE(npt_inputs_fail(&capability, &npt_ledger, npt_regions,
            NPT_TEST_REGIONS, invalid) == 0);
    npt_regions_setup();
    npt_regions[14].size = UINT64_C(0x201000);
    REQUIRE(npt_inputs_fail(&capability, &npt_ledger, npt_regions,
            NPT_TEST_REGIONS, invalid) == 0);
    npt_regions[14].base = UINT64_C(1) << 48;
    npt_regions[14].size = UINT64_C(0x1000);
    REQUIRE(npt_inputs_fail(&capability, &npt_ledger, npt_regions,
            NPT_TEST_REGIONS, invalid) == 0);
    npt_regions[14].base = UINT64_C(0xffffffe00000);
    npt_regions[14].size = UINT64_C(0xfffffffffffff000);
    REQUIRE(npt_inputs_fail(&capability, &npt_ledger, npt_regions,
            NPT_TEST_REGIONS, invalid) == 0);
    npt_regions_setup();
    {
        static const uint8_t bad_permissions[6] = {0, 2, 4, 6, 9, 0x83};
        for (i = 0; i < 6u; ++i) {
            npt_regions[1].permissions = bad_permissions[i];
            REQUIRE(npt_inputs_fail(&capability, &npt_ledger, npt_regions,
                    NPT_TEST_REGIONS, invalid) == 0);
        }
    }
    npt_regions[1].permissions = 7; /* RWX without the audit flag */
    REQUIRE(npt_inputs_fail(&capability, &npt_ledger, npt_regions,
            NPT_TEST_REGIONS, invalid) == 0);
    npt_regions_setup();
    npt_regions[6].writable_executable_audited = 2;
    REQUIRE(npt_inputs_fail(&capability, &npt_ledger, npt_regions,
            NPT_TEST_REGIONS, invalid) == 0);
    npt_regions_setup();
    npt_regions[6].pat_index = 8;
    REQUIRE(npt_inputs_fail(&capability, &npt_ledger, npt_regions,
            NPT_TEST_REGIONS, invalid) == 0);
    npt_regions[6].pat_index = 0xff;
    REQUIRE(npt_inputs_fail(&capability, &npt_ledger, npt_regions,
            NPT_TEST_REGIONS, invalid) == 0);
    for (i = 0; i < 5u; ++i) {
        npt_regions_setup();
        npt_regions[6].reserved[i] = 1;
        REQUIRE(npt_inputs_fail(&capability, &npt_ledger, npt_regions,
                NPT_TEST_REGIONS, invalid) == 0);
    }
    /* The audit flag is allowed on a region that does not need it. */
    npt_regions_setup();
    npt_regions[6].writable_executable_audited = 1;
    REQUIRE(npt_required_is(&capability, &npt_ledger, NPT_TEST_REGIONS,
            NPT_TEST_NEEDED) == 0);
    npt_regions_setup();

    /* The pool, which only build reads. */
    REQUIRE(npt_build_fails(&capability, &npt_ledger, npt_regions,
            NPT_TEST_REGIONS, npt_pool, 0, &npt_test_space, invalid) == 0);
    REQUIRE(npt_build_fails(&capability, &npt_ledger, npt_regions,
            NPT_TEST_REGIONS, npt_pool, LAPISID_NPT_MAX_POOL_TABLES + 1u,
            &npt_test_space, invalid) == 0);
    /* At exactly LAPISID_NPT_MAX_POOL_TABLES the capacity passes and the
     * entries are judged: entry 16 on is no table page of the ledger. No
     * table is read or written. */
    REQUIRE(npt_big_pool_setup(&capability) == 0);
    REQUIRE(npt_build_fails(&capability, &npt_ledger, npt_regions,
            NPT_TEST_REGIONS, npt_big_pool, LAPISID_NPT_MAX_POOL_TABLES,
            &npt_test_space, audit) == 0);
    location = npt_pool[3];
    npt_pool[3].table = (lapisid_translation_table *)0;
    REQUIRE(npt_build_fails(&capability, &npt_ledger, npt_regions,
            NPT_TEST_REGIONS, npt_pool, NPT_TEST_NEEDED, &npt_test_space,
            invalid) == 0);
    npt_pool[3].table = (lapisid_translation_table *)(uintptr_t)
        ((uintptr_t)location.table + 8u);
    REQUIRE(npt_build_fails(&capability, &npt_ledger, npt_regions,
            NPT_TEST_REGIONS, npt_pool, NPT_TEST_NEEDED, &npt_test_space,
            invalid) == 0);
    npt_pool[3].table = npt_pool[2].table;
    REQUIRE(npt_build_fails(&capability, &npt_ledger, npt_regions,
            NPT_TEST_REGIONS, npt_pool, NPT_TEST_NEEDED, &npt_test_space,
            invalid) == 0);
    npt_pool[3].table = npt_pool[4].table;
    npt_pool[4].table = location.table;
    REQUIRE(npt_build_fails(&capability, &npt_ledger, npt_regions,
            NPT_TEST_REGIONS, npt_pool, NPT_TEST_NEEDED, &npt_test_space,
            invalid) == 0);
    npt_pool_setup();
    npt_pool[3].physical_address += UINT64_C(0x800);
    REQUIRE(npt_build_fails(&capability, &npt_ledger, npt_regions,
            NPT_TEST_REGIONS, npt_pool, NPT_TEST_NEEDED, &npt_test_space,
            invalid) == 0);
    npt_pool[3].physical_address = npt_pool[2].physical_address;
    REQUIRE(npt_build_fails(&capability, &npt_ledger, npt_regions,
            NPT_TEST_REGIONS, npt_pool, NPT_TEST_NEEDED, &npt_test_space,
            invalid) == 0);
    npt_pool[3].physical_address = npt_pool[4].physical_address;
    npt_pool[4].physical_address = location.physical_address;
    REQUIRE(npt_build_fails(&capability, &npt_ledger, npt_regions,
            NPT_TEST_REGIONS, npt_pool, NPT_TEST_NEEDED, &npt_test_space,
            invalid) == 0);
    npt_pool_setup();
    npt_pool[15].physical_address = UINT64_C(1) << 48;
    REQUIRE(npt_build_fails(&capability, &npt_ledger, npt_regions,
            NPT_TEST_REGIONS, npt_pool, NPT_TEST_NEEDED, &npt_test_space,
            invalid) == 0);
    npt_pool_setup();

    /* No pool table may hold *space or an input, and *space may not
     * overlap an input. */
    REQUIRE(npt_build_fails(&capability, &npt_ledger, npt_regions,
            NPT_TEST_REGIONS, npt_pool, NPT_TEST_NEEDED,
            (lapisid_npt_space *)(void *)&npt_tables[3], invalid) == 0);
    memcpy(&npt_tables[2], npt_regions, sizeof(npt_region_list));
    REQUIRE(npt_build_fails(&capability, &npt_ledger,
            (const lapisid_npt_region *)(const void *)&npt_tables[2],
            NPT_TEST_REGIONS, npt_pool, NPT_TEST_NEEDED, &npt_test_space,
            invalid) == 0);
    memcpy(&npt_tables[4], npt_pool, sizeof(npt_pool[0]) * NPT_TEST_NEEDED);
    REQUIRE(npt_build_fails(&capability, &npt_ledger, npt_regions,
            NPT_TEST_REGIONS, (lapisid_table_location *)(void *)&npt_tables[4],
            NPT_TEST_NEEDED, &npt_test_space, invalid) == 0);
    memcpy(&npt_tables[5], &capability, sizeof(capability));
    REQUIRE(npt_build_fails(
            (const lapisid_svm_capability *)(const void *)&npt_tables[5],
            &npt_ledger, npt_regions, NPT_TEST_REGIONS, npt_pool,
            NPT_TEST_NEEDED, &npt_test_space, invalid) == 0);
    memcpy(&npt_tables[6], &npt_ledger, sizeof(npt_ledger));
    REQUIRE(npt_build_fails(&capability,
            (const lapisid_page_ledger *)(const void *)&npt_tables[6],
            npt_regions, NPT_TEST_REGIONS, npt_pool, NPT_TEST_NEEDED,
            &npt_test_space, invalid) == 0);
    memcpy(&npt_tables[7], npt_records, sizeof(npt_records));
    moved = npt_ledger;
    moved.records = (lapisid_page_record *)(void *)&npt_tables[7];
    REQUIRE(lapisid_page_ledger_audit(&moved) == LAPISID_STATUS_OK);
    REQUIRE(npt_build_fails(&capability, &moved, npt_regions,
            NPT_TEST_REGIONS, npt_pool, NPT_TEST_NEEDED, &npt_test_space,
            invalid) == 0);
    memcpy(region_alias.regions, npt_region_list, sizeof(npt_region_list));
    REQUIRE(npt_build_fails(&capability, &npt_ledger, region_alias.regions,
            NPT_TEST_REGIONS, npt_pool, NPT_TEST_NEEDED, &region_alias.space,
            invalid) == 0);
    REQUIRE(memcmp(region_alias.regions, npt_region_list,
            sizeof(npt_region_list)) == 0);
    memcpy(pool_alias.pool, npt_pool, sizeof(pool_alias.pool));
    REQUIRE(npt_build_fails(&capability, &npt_ledger, npt_regions,
            NPT_TEST_REGIONS, pool_alias.pool, NPT_TEST_NEEDED,
            &pool_alias.space, invalid) == 0);
    memcpy(&ledger_alias.ledger, &npt_ledger, sizeof(npt_ledger));
    REQUIRE(npt_build_fails(&capability, &ledger_alias.ledger, npt_regions,
            NPT_TEST_REGIONS, npt_pool, NPT_TEST_NEEDED, &ledger_alias.space,
            invalid) == 0);
    memcpy(&capability_alias.capability, &capability, sizeof(capability));
    REQUIRE(npt_build_fails(&capability_alias.capability, &npt_ledger,
            npt_regions, NPT_TEST_REGIONS, npt_pool, NPT_TEST_NEEDED,
            &capability_alias.space, invalid) == 0);
    memcpy(records_alias.records, npt_records, sizeof(npt_records));
    moved = npt_ledger;
    moved.records = records_alias.records;
    REQUIRE(npt_build_fails(&capability, &moved, npt_regions,
            NPT_TEST_REGIONS, npt_pool, NPT_TEST_NEEDED, &records_alias.space,
            invalid) == 0);
    /* Overlaps that do not begin at a table's first byte: an input and
     * *space starting inside a pool table. Then, with the pool naming
     * tables 1 to 16 and table 0 outside it, inputs that start in table 0
     * and reach table 1 only by their length: regions[14], pool[15] and
     * records[200] at table 1's first byte. */
    {
        unsigned char *const inside = (unsigned char *)&npt_tables[2] + 0x800;
        unsigned char *const below = (unsigned char *)&npt_tables[1];
        lapisid_npt_region *moved_regions;
        lapisid_table_location *moved_pool;
        memcpy(inside, npt_region_list, sizeof(npt_region_list));
        REQUIRE(npt_build_fails(&capability, &npt_ledger,
                (const lapisid_npt_region *)(const void *)inside,
                NPT_TEST_REGIONS, npt_pool, NPT_TEST_NEEDED, &npt_test_space,
                invalid) == 0);
        REQUIRE(npt_build_fails(&capability, &npt_ledger, npt_regions,
                NPT_TEST_REGIONS, npt_pool, NPT_TEST_NEEDED,
                (lapisid_npt_space *)(void *)
                    ((unsigned char *)&npt_tables[3] + 0x800),
                invalid) == 0);
        for (i = 0; i < NPT_TEST_NEEDED; ++i)
            npt_pool[i].table = &npt_tables[i + 1u];
        moved_regions = (lapisid_npt_region *)(void *)
            (below - 14u * sizeof(npt_regions[0]));
        memcpy(moved_regions, npt_region_list, sizeof(npt_region_list));
        REQUIRE(npt_build_fails(&capability, &npt_ledger, moved_regions,
                NPT_TEST_REGIONS, npt_pool, NPT_TEST_NEEDED, &npt_test_space,
                invalid) == 0);
        moved_pool = (lapisid_table_location *)(void *)
            (below - 15u * sizeof(npt_pool[0]));
        memcpy(moved_pool, npt_pool, sizeof(npt_pool[0]) * NPT_TEST_NEEDED);
        REQUIRE(npt_build_fails(&capability, &npt_ledger, npt_regions,
                NPT_TEST_REGIONS, moved_pool, NPT_TEST_NEEDED, &npt_test_space,
                invalid) == 0);
        REQUIRE(200u * sizeof(npt_records[0]) <= sizeof(npt_tables[0]));
        moved = npt_ledger;
        moved.records = (lapisid_page_record *)(void *)
            (below - 200u * sizeof(npt_records[0]));
        memcpy(moved.records, npt_records, sizeof(npt_records));
        REQUIRE(lapisid_page_ledger_audit(&moved) == LAPISID_STATUS_OK);
        REQUIRE(npt_build_fails(&capability, &moved, npt_regions,
                NPT_TEST_REGIONS, npt_pool, NPT_TEST_NEEDED, &npt_test_space,
                invalid) == 0);
        /* The shifted pool itself builds once no input lies in it: only
         * the overlaps above were refused. */
        REQUIRE(lapisid_npt_space_build(&capability, &npt_ledger,
                npt_regions, NPT_TEST_REGIONS, npt_pool, NPT_TEST_NEEDED,
                &npt_test_space) == LAPISID_STATUS_OK);
        REQUIRE(lapisid_npt_space_audit(&npt_test_space) ==
                LAPISID_STATUS_OK);
    }
    npt_pool_setup();
    memset(&npt_test_space, 0xa5, sizeof(npt_test_space));
    /* required_tables' output may not lie in an input either. */
    REQUIRE(lapisid_npt_space_required_tables(&capability, &npt_ledger,
            npt_regions, NPT_TEST_REGIONS,
            (uint32_t *)(void *)&npt_regions[1].size) == invalid);
    REQUIRE(memcmp(npt_regions, npt_region_list, sizeof(npt_region_list)) == 0);
    memcpy(&ledger_copy, &npt_ledger, sizeof(ledger_copy));
    REQUIRE(lapisid_npt_space_required_tables(&capability, &npt_ledger,
            npt_regions, NPT_TEST_REGIONS, &npt_ledger.range_count) == invalid);
    REQUIRE(memcmp(&ledger_copy, &npt_ledger, sizeof(ledger_copy)) == 0);
    memcpy(records_copy, npt_records, sizeof(records_copy));
    REQUIRE(lapisid_npt_space_required_tables(&capability, &npt_ledger,
            npt_regions, NPT_TEST_REGIONS,
            (uint32_t *)(void *)&npt_records[5]) == invalid);
    REQUIRE(memcmp(records_copy, npt_records, sizeof(records_copy)) == 0);
    memcpy(&bad, &capability, sizeof(bad));
    REQUIRE(lapisid_npt_space_required_tables(&bad, &npt_ledger, npt_regions,
            NPT_TEST_REGIONS, (uint32_t *)(void *)&bad) == invalid);
    REQUIRE(memcmp(&bad, &capability, sizeof(bad)) == 0);
    npt_pool_setup();

    /* The ledger's table pages must be exactly the pool. */
    npt_pool[15].physical_address = UINT64_C(0x08050000); /* free */
    REQUIRE(npt_build_fails(&capability, &npt_ledger, npt_regions,
            NPT_TEST_REGIONS, npt_pool, NPT_TEST_NEEDED, &npt_test_space,
            audit) == 0);
    npt_pool[15].physical_address = UINT64_C(0x08020000); /* LP 0's VMCB */
    REQUIRE(npt_build_fails(&capability, &npt_ledger, npt_regions,
            NPT_TEST_REGIONS, npt_pool, NPT_TEST_NEEDED, &npt_test_space,
            audit) == 0);
    npt_pool[15].physical_address = UINT64_C(0x09000000); /* no range */
    REQUIRE(npt_build_fails(&capability, &npt_ledger, npt_regions,
            NPT_TEST_REGIONS, npt_pool, NPT_TEST_NEEDED, &npt_test_space,
            audit) == 0);
    npt_pool[15].physical_address = UINT64_C(0x1000000000); /* range B */
    REQUIRE(npt_build_fails(&capability, &npt_ledger, npt_regions,
            NPT_TEST_REGIONS, npt_pool, NPT_TEST_NEEDED, &npt_test_space,
            audit) == 0);
    npt_pool_setup();
    REQUIRE(npt_build_fails(&capability, &npt_ledger, npt_regions,
            NPT_TEST_REGIONS, npt_pool, NPT_TEST_NEEDED - 1u, &npt_test_space,
            audit) == 0);
    REQUIRE(npt_ledger_setup(&npt_other_ledger, npt_other_records,
            LAPISID_BACKEND_SVM, 48, NPT_TEST_NEEDED + 1u) == LAPISID_STATUS_OK);
    REQUIRE(npt_build_fails(&capability, &npt_other_ledger, npt_regions,
            NPT_TEST_REGIONS, npt_pool, NPT_TEST_NEEDED, &npt_test_space,
            audit) == 0);
    /* All of that is judged before the size: a pool of 15 exact claims
     * is too small for this space. */
    REQUIRE(npt_ledger_setup(&npt_other_ledger, npt_other_records,
            LAPISID_BACKEND_SVM, 48, NPT_TEST_NEEDED - 1u) == LAPISID_STATUS_OK);
    REQUIRE(npt_build_fails(&capability, &npt_other_ledger, npt_regions,
            NPT_TEST_REGIONS, npt_pool, NPT_TEST_NEEDED - 1u, &npt_test_space,
            unsupported) == 0);

    /* The table limit. One region over all of 2^48 bytes needs 262659
     * tables (262657 without the fixture's two ranges, which each split a
     * 2-MByte block), more than LAPISID_NPT_MAX_POOL_TABLES. From 0 over
     * 65405 GiB it needs exactly that many: the root, 128 PDPTs, 65405 PDs
     * and the two page tables of the ranges; one GiB more is refused. */
    npt_regions_setup();
    npt_regions[0].base = 0;
    npt_regions[0].size = UINT64_C(1) << 48;
    npt_regions[0].permissions = 1;
    npt_regions[0].writable_executable_audited = 0;
    REQUIRE(npt_required_fails(&capability, &npt_ledger, npt_regions, 1,
            unsupported) == 0);
    REQUIRE(npt_build_fails(&capability, &npt_ledger, npt_regions, 1,
            npt_pool, NPT_TEST_NEEDED, &npt_test_space, unsupported) == 0);
    npt_regions[0].size = UINT64_C(65405) << 30;
    REQUIRE(npt_required_is(&capability, &npt_ledger, 1,
            LAPISID_NPT_MAX_POOL_TABLES) == 0);
    npt_regions[0].size = UINT64_C(65406) << 30;
    REQUIRE(npt_required_fails(&capability, &npt_ledger, npt_regions, 1,
            unsupported) == 0);
    /* LAPISID_NPT_MAX_REGIONS one-page regions two pages apart from 4 GiB:
     * 8 MBytes in four page tables, one PD, PDPT and root; one more region
     * is refused. */
    for (i = 0; i <= LAPISID_NPT_MAX_REGIONS; ++i) {
        memset(&npt_regions[i], 0, sizeof(npt_regions[i]));
        npt_regions[i].base = UINT64_C(0x100000000) + UINT64_C(0x2000) * i;
        npt_regions[i].size = UINT64_C(0x1000);
        npt_regions[i].permissions = 1;
    }
    REQUIRE(npt_required_is(&capability, &npt_ledger, LAPISID_NPT_MAX_REGIONS,
            7) == 0);
    REQUIRE(npt_inputs_fail(&capability, &npt_ledger, npt_regions,
            LAPISID_NPT_MAX_REGIONS + 1u, invalid) == 0);
    REQUIRE(lapisid_npt_space_build(&capability, &npt_ledger, npt_regions,
            LAPISID_NPT_MAX_REGIONS, npt_pool, NPT_TEST_NEEDED,
            &npt_test_space) == LAPISID_STATUS_OK);
    REQUIRE(npt_test_space.table_count == 7);
    REQUIRE(npt_tables_zero(7, NPT_TEST_NEEDED) == 0);
    REQUIRE(lapisid_npt_space_audit(&npt_test_space) == LAPISID_STATUS_OK);
    REQUIRE(npt_lookup_is(&npt_test_space, UINT64_C(0x1007fe000),
            LAPISID_MEMORY_READ, LAPISID_STATUS_OK, UINT64_C(0x1007fe000)) == 0);
    REQUIRE(npt_lookup_is(&npt_test_space, UINT64_C(0x1007ff000),
            LAPISID_MEMORY_READ, audit, 0) == 0);
    REQUIRE(npt_lookup_is(&npt_test_space, UINT64_C(0x100800000),
            LAPISID_MEMORY_READ, audit, 0) == 0);
    REQUIRE(npt_lookup_is(&npt_test_space, UINT64_C(0x100000000),
            LAPISID_MEMORY_WRITE, audit, 0) == 0);
    /* A region wholly inside a protected range maps nothing and needs no
     * table; the page after range B needs a PD and a PT. */
    npt_regions_setup();
    npt_regions[1].base = UINT64_C(0x1000000000);
    npt_regions[1].size = UINT64_C(0x10000);
    npt_regions[1].permissions = 1;
    REQUIRE(npt_required_is(&capability, &npt_ledger, 2, 4) == 0);
    npt_regions[1].base = UINT64_C(0x1000010000);
    npt_regions[1].size = UINT64_C(0x1000);
    REQUIRE(npt_required_is(&capability, &npt_ledger, 2, 6) == 0);

    /* A pool whose first page, the root and so N_CR3, is at PA 0: build
     * refuses it, though the ledger protects and claims that page, since
     * the VMCB refuses N_CR3 0. The same pool one page up builds. */
    {
        lapisid_protected_range low[2];
        low[0].base = 0;
        low[0].size = UINT64_C(0x00100000);
        low[1].base = UINT64_C(0x1000000000);
        low[1].size = UINT64_C(0x00010000);
        npt_regions_setup();
        npt_pool_setup();
        memset(&npt_other_ledger, 0, sizeof(npt_other_ledger));
        REQUIRE(lapisid_page_ledger_initialize(low, 2, LAPISID_BACKEND_SVM,
                48, 2, npt_other_records, NPT_TEST_RECORDS,
                &npt_other_ledger) == LAPISID_STATUS_OK);
        for (i = 0; i < NPT_TEST_NEEDED; ++i) {
            npt_pool[i].physical_address = UINT64_C(0x1000) * (i + 1u);
            REQUIRE(lapisid_page_ledger_claim(&npt_other_ledger,
                    npt_pool[i].physical_address, 1,
                    LAPISID_PAGE_TRANSLATION_TABLE,
                    LAPISID_LP_INDEX_UNKNOWN) == LAPISID_STATUS_OK);
        }
        REQUIRE(lapisid_npt_space_build(&capability, &npt_other_ledger,
                npt_regions, NPT_TEST_REGIONS, npt_pool, NPT_TEST_NEEDED,
                &npt_test_space) == LAPISID_STATUS_OK);
        REQUIRE(npt_test_space.root_pa == UINT64_C(0x1000) &&
                npt_test_space.table_count == NPT_TEST_NEEDED - 1u);
        REQUIRE(lapisid_npt_space_check_binding(&npt_test_space, &capability,
                &npt_other_ledger) == LAPISID_STATUS_OK);
        REQUIRE(lapisid_page_ledger_release(&npt_other_ledger,
                UINT64_C(0x10000), LAPISID_PAGE_TRANSLATION_TABLE,
                LAPISID_LP_INDEX_UNKNOWN) == LAPISID_STATUS_OK);
        REQUIRE(lapisid_page_ledger_claim(&npt_other_ledger, 0, 1,
                LAPISID_PAGE_TRANSLATION_TABLE,
                LAPISID_LP_INDEX_UNKNOWN) == LAPISID_STATUS_OK);
        for (i = 0; i < NPT_TEST_NEEDED; ++i)
            npt_pool[i].physical_address = UINT64_C(0x1000) * i;
        REQUIRE(lapisid_page_ledger_check_table_pool(&npt_other_ledger,
                npt_pool, NPT_TEST_NEEDED) == LAPISID_STATUS_OK);
        REQUIRE(npt_build_fails(&capability, &npt_other_ledger, npt_regions,
                NPT_TEST_REGIONS, npt_pool, NPT_TEST_NEEDED, &npt_test_space,
                invalid) == 0);
    }
    npt_regions_setup();
    npt_pool_setup();
    return 0;
}

static int test_npt_space_widths(void)
{
    const lapisid_status ok = LAPISID_STATUS_OK;
    const lapisid_status invalid = LAPISID_STATUS_INVALID_ARGUMENT;
    const lapisid_status audit = LAPISID_STATUS_AUDIT_REQUIRED;
    const uint64_t sme_limit = UINT64_C(1) << 43;
    lapisid_svm_capability capability;
    lapisid_svm_capability legacy;
    lapisid_svm_capability narrow;
    lapisid_svm_capability sme;
    lapisid_svm_capability wide;
    lapisid_vmcb_control_layout layout;
    uint64_t saved;
    uint32_t i;
    REQUIRE(npt_fixture(NPT_TEST_NEEDED, &capability, &legacy) == 0);
    memset(&layout, 0, sizeof(layout));
    layout.vmcb_pa = UINT64_C(0x08020000);
    layout.msrpm_pa = UINT64_C(0x08030000);
    layout.iopm_pa = UINT64_C(0x08032000);
    layout.nested_cr3_pa = NPT_TEST_POOL_PA;
    layout.guest_asid = 1;

    /* A guest width of 40 (Fn8000_0008_EAX[23:16]) below the effective
     * width of 48: the space ends at 2^40, so the region at the top of
     * 2^48 is refused, and a space built for it is bound to that
     * capability only. */
    REQUIRE(npt_gate_capability(2, UINT32_C(0x00283030), 0, &narrow) == 0);
    REQUIRE(narrow.guest_physical_address_bits == 40 &&
            narrow.effective_physical_address_bits == 48);
    REQUIRE(npt_inputs_fail(&narrow, &npt_ledger, npt_regions,
            NPT_TEST_REGIONS, invalid) == 0);
    REQUIRE(npt_required_is(&narrow, &npt_ledger, NPT_TEST_REGIONS - 1u,
            NPT_TEST_NEEDED - 2u) == 0);
    REQUIRE(lapisid_npt_space_build(&narrow, &npt_ledger, npt_regions,
            NPT_TEST_REGIONS - 1u, npt_pool, NPT_TEST_NEEDED,
            &npt_test_space) == ok);
    REQUIRE(npt_test_space.address_bits == 40 &&
            npt_test_space.table_count == NPT_TEST_NEEDED - 2u);
    for (i = 0; i < LAPISID_PAGE_TABLE_ENTRY_COUNT; ++i)
        REQUIRE(npt_tables[0].entries[i] == (i == 0 ? npt_table_entry(1) :
                i == 1 ? npt_table_entry(11) : 0));
    REQUIRE(npt_tables_are(1, NPT_TEST_NEEDED - 2u) == 0);
    REQUIRE(npt_tables_zero(NPT_TEST_NEEDED - 2u, NPT_TEST_NEEDED) == 0);
    REQUIRE(lapisid_npt_space_check_binding(&npt_test_space, &narrow,
            &npt_ledger) == ok);
    REQUIRE(lapisid_npt_space_check_binding(&npt_test_space, &capability,
            &npt_ledger) == audit);
    REQUIRE(lapisid_vmcb_check_npt_ownership(&narrow, &npt_ledger,
            &npt_test_space, &layout, 0) == ok);
    REQUIRE(lapisid_vmcb_check_npt_ownership(&capability, &npt_ledger,
            &npt_test_space, &layout, 0) == audit);
    /* Lookup decodes leaf addresses below this space's own width, 2^40,
     * not below the effective width: the leaf at 512 GiB moved above 2^40
     * is refused; moved to 0, below it, it is decoded and only the audit
     * refuses it. */
    saved = npt_tables[12].entries[0];
    REQUIRE(saved == (UINT64_C(0x8000000000) | UINT64_C(0xff) | NPT_TEST_NX));
    npt_tables[12].entries[0] = saved | (UINT64_C(1) << 41);
    REQUIRE(npt_lookup_is(&npt_test_space, UINT64_C(0x8000000000),
            LAPISID_MEMORY_READ, audit, 0) == 0);
    REQUIRE(lapisid_npt_space_audit(&npt_test_space) == audit);
    npt_tables[12].entries[0] = saved ^ (UINT64_C(1) << 39);
    REQUIRE(npt_lookup_is(&npt_test_space, UINT64_C(0x8000000000),
            LAPISID_MEMORY_READ, ok, 0) == 0);
    REQUIRE(lapisid_npt_space_audit(&npt_test_space) == audit);
    npt_tables[12].entries[0] = saved;
    REQUIRE(lapisid_npt_space_audit(&npt_test_space) == ok);
    /* The space's own effective width is bound too: with memory
     * encryption and the same guest width the mapping width is still 40,
     * but this space was built at an effective width of 48. */
    REQUIRE(npt_gate_capability(2, UINT32_C(0x00283030),
            LAPISID_SYSCFG_MEM_ENCRYPTION_MODE_EN, &sme) == 0);
    REQUIRE(sme.effective_physical_address_bits == 43 &&
            sme.guest_physical_address_bits == 40);
    REQUIRE(npt_ledger_setup(&npt_other_ledger, npt_other_records,
            LAPISID_BACKEND_SVM, 43, NPT_TEST_NEEDED) == ok);
    REQUIRE(lapisid_npt_space_check_binding(&npt_test_space, &sme,
            &npt_other_ledger) == audit);

    /* Memory encryption on (SYSCFG MemEncryptionModeEn): effective width
     * 43, C-bit 51. The ledger must be at 43 bits; a 48-bit ledger is
     * refused with this capability and a 43-bit one with the 48-bit
     * capability (DOC5-03), here as in the binding. */
    REQUIRE(npt_gate_capability(2, 0, LAPISID_SYSCFG_MEM_ENCRYPTION_MODE_EN,
            &sme) == 0);
    REQUIRE(sme.effective_physical_address_bits == 43 &&
            sme.guest_physical_address_bits == 48);
    REQUIRE(npt_ledger_setup(&npt_other_ledger, npt_other_records,
            LAPISID_BACKEND_SVM, 43, NPT_TEST_NEEDED) == ok);
    REQUIRE(npt_inputs_fail(&sme, &npt_ledger, npt_regions, NPT_TEST_REGIONS,
            audit) == 0);
    npt_regions[14].base = sme_limit - UINT64_C(0x200000);
    REQUIRE(npt_inputs_fail(&capability, &npt_other_ledger, npt_regions,
            NPT_TEST_REGIONS, audit) == 0);
    /* Regions end at or below 2^43. */
    npt_regions[14].base = sme_limit - UINT64_C(0x1000);
    npt_regions[14].size = UINT64_C(0x2000);
    REQUIRE(npt_inputs_fail(&sme, &npt_other_ledger, npt_regions,
            NPT_TEST_REGIONS, invalid) == 0);
    npt_regions[14].base = sme_limit;
    npt_regions[14].size = UINT64_C(0x1000);
    REQUIRE(npt_inputs_fail(&sme, &npt_other_ledger, npt_regions,
            NPT_TEST_REGIONS, invalid) == 0);
    npt_regions[14].base = sme_limit - UINT64_C(0x200000);
    npt_regions[14].size = UINT64_C(0x200000);
    REQUIRE(npt_required_is(&sme, &npt_other_ledger, NPT_TEST_REGIONS,
            NPT_TEST_NEEDED) == 0);
    REQUIRE(lapisid_npt_space_build(&sme, &npt_other_ledger, npt_regions,
            NPT_TEST_REGIONS, npt_pool, NPT_TEST_NEEDED, &npt_test_space) ==
            ok);
    REQUIRE(npt_test_space.address_bits == 43 &&
            npt_test_space.effective_physical_address_bits == 43);
    /* The same tables as at 48 bits except where the last region now
     * lies: PML4 slot 15, then PDPT and PD slot 511. */
    for (i = 0; i < LAPISID_PAGE_TABLE_ENTRY_COUNT; ++i) {
        REQUIRE(npt_tables[0].entries[i] == (i == 0 ? npt_table_entry(1) :
                i == 1 ? npt_table_entry(11) :
                i == 15 ? npt_table_entry(14) : 0));
        REQUIRE(npt_tables[15].entries[i] == (i == 511 ?
                ((sme_limit - UINT64_C(0x200000)) | UINT64_C(0xe7) |
                 NPT_TEST_NX) : 0));
    }
    REQUIRE(npt_tables_are(1, 15) == 0);
    REQUIRE(lapisid_npt_space_audit(&npt_test_space) == ok);
    REQUIRE(lapisid_npt_space_check_binding(&npt_test_space, &sme,
            &npt_other_ledger) == ok);
    REQUIRE(lapisid_npt_space_check_binding(&npt_test_space, &capability,
            &npt_other_ledger) == audit);
    REQUIRE(lapisid_npt_space_check_binding(&npt_test_space, &sme,
            &npt_ledger) == audit);
    REQUIRE(lapisid_vmcb_check_npt_ownership(&sme, &npt_other_ledger,
            &npt_test_space, &layout, 0) == ok);
    REQUIRE(lapisid_vmcb_check_npt_ownership(&sme, &npt_ledger,
            &npt_test_space, &layout, 0) == audit);
    /* Nothing at or above 2^43 is mapped, for example the page at 2^43 or
     * guest physical (1 << 47) | root. The C-bit is bit 51 here; for system
     * physical addresses bits 47:43 are reserved under SME. */
    REQUIRE(npt_lookup_is(&npt_test_space, sme_limit - UINT64_C(0x1000),
            LAPISID_MEMORY_WRITE, ok, sme_limit - UINT64_C(0x1000)) == 0);
    REQUIRE(npt_lookup_is(&npt_test_space, sme_limit, LAPISID_MEMORY_READ,
            audit, 0) == 0);
    REQUIRE(npt_lookup_is(&npt_test_space,
            (UINT64_C(1) << 47) | NPT_TEST_POOL_PA, LAPISID_MEMORY_READ,
            audit, 0) == 0);
    /* A leaf moved above the width does not decode, also with only the
     * C-bit (bit 51) set, which names the same page's encrypted alias;
     * moved below the width it decodes, as the hardware would follow it,
     * and only the audit refuses it. */
    saved = npt_tables[12].entries[0];
    npt_tables[12].entries[0] = saved | (UINT64_C(1) << 47);
    REQUIRE(npt_lookup_is(&npt_test_space, UINT64_C(0x8000000000),
            LAPISID_MEMORY_READ, audit, 0) == 0);
    REQUIRE(lapisid_npt_space_audit(&npt_test_space) == audit);
    npt_tables[12].entries[0] = saved | (UINT64_C(1) << 51);
    REQUIRE(npt_lookup_is(&npt_test_space, UINT64_C(0x8000000000),
            LAPISID_MEMORY_READ, audit, 0) == 0);
    REQUIRE(lapisid_npt_space_audit(&npt_test_space) == audit);
    npt_tables[12].entries[0] = saved ^ (UINT64_C(1) << 42);
    REQUIRE(npt_lookup_is(&npt_test_space, UINT64_C(0x8000000000),
            LAPISID_MEMORY_READ, ok, UINT64_C(0x48000000000)) == 0);
    REQUIRE(lapisid_npt_space_audit(&npt_test_space) == audit);
    npt_tables[12].entries[0] = saved;
    REQUIRE(lapisid_npt_space_audit(&npt_test_space) == ok);

    /* Effective and guest widths of 52 (Fn8000_0008_EAX 3034h; a guest
     * width of 0 means the physical width): four-level tables still end at
     * 2^48, so the fixture regions build into the same tables and a region
     * at 2^48 is refused though the effective width would allow it. The
     * space is bound to that capability and a 52-bit ledger. */
    npt_regions_setup();
    REQUIRE(npt_gate_capability(2, UINT32_C(0x00003034), 0, &wide) == 0);
    REQUIRE(wide.effective_physical_address_bits == 52 &&
            wide.guest_physical_address_bits == 52);
    REQUIRE(npt_ledger_setup(&npt_other_ledger, npt_other_records,
            LAPISID_BACKEND_SVM, 52, NPT_TEST_NEEDED) == ok);
    REQUIRE(lapisid_npt_space_build(&wide, &npt_other_ledger, npt_regions,
            NPT_TEST_REGIONS, npt_pool, NPT_TEST_NEEDED, &npt_test_space) ==
            ok);
    REQUIRE(npt_test_space.address_bits == 48 &&
            npt_test_space.effective_physical_address_bits == 52);
    REQUIRE(npt_tables_are(0, NPT_TEST_NEEDED) == 0);
    REQUIRE(lapisid_npt_space_audit(&npt_test_space) == ok);
    REQUIRE(lapisid_npt_space_check_binding(&npt_test_space, &wide,
            &npt_other_ledger) == ok);
    REQUIRE(lapisid_vmcb_check_npt_ownership(&wide, &npt_other_ledger,
            &npt_test_space, &layout, 0) == ok);
    npt_regions[14].base = UINT64_C(1) << 48;
    npt_regions[14].size = UINT64_C(0x1000);
    REQUIRE(npt_inputs_fail(&wide, &npt_other_ledger, npt_regions,
            NPT_TEST_REGIONS, invalid) == 0);
    npt_regions_setup();
    return 0;
}

/* Protected ranges that end and start on 2-MByte boundaries inside the RAM
 * region: 07F00000h..08000000h (256 pages, holding the pool) and
 * 08200000h..08210000h. The blocks holding them get page tables; the block
 * between them, touching both, is one 2-MByte leaf. */
static int test_npt_space_range_edges(void)
{
    const lapisid_status ok = LAPISID_STATUS_OK;
    const lapisid_status audit = LAPISID_STATUS_AUDIT_REQUIRED;
    const uint64_t pool_base = UINT64_C(0x07f00000);
    lapisid_svm_capability capability;
    lapisid_svm_capability legacy;
    lapisid_protected_range ranges[2];
    uint32_t i;
    REQUIRE(npt_fixture(0, &capability, &legacy) == 0);
    ranges[0].base = pool_base;
    ranges[0].size = UINT64_C(0x00100000);
    ranges[1].base = UINT64_C(0x08200000);
    ranges[1].size = UINT64_C(0x00010000);
    memset(&npt_other_ledger, 0, sizeof(npt_other_ledger));
    REQUIRE(lapisid_page_ledger_initialize(ranges, 2, LAPISID_BACKEND_SVM, 48,
            2, npt_other_records, NPT_TEST_RECORDS, &npt_other_ledger) == ok);
    for (i = 0; i < NPT_TEST_TABLES; ++i) {
        npt_pool[i].physical_address = pool_base + UINT64_C(0x1000) * i;
        REQUIRE(lapisid_page_ledger_claim(&npt_other_ledger,
                npt_pool[i].physical_address, 1,
                LAPISID_PAGE_TRANSLATION_TABLE, LAPISID_LP_INDEX_UNKNOWN) == ok);
    }
    REQUIRE(npt_required_is(&capability, &npt_other_ledger, NPT_TEST_REGIONS,
            NPT_TEST_NEEDED + 1u) == 0);
    REQUIRE(lapisid_npt_space_build(&capability, &npt_other_ledger,
            npt_regions, NPT_TEST_REGIONS, npt_pool, NPT_TEST_TABLES,
            &npt_test_space) == ok);
    REQUIRE(npt_test_space.table_count == NPT_TEST_NEEDED + 1u &&
            npt_test_space.root_pa == pool_base);
    /* PD 2: page tables 3, 4 and 5 at slots 0, 63 and 65, 2-MByte leaves
     * at 62 and 64, page tables 6 and 7 at slots 256 and 384. */
    REQUIRE(npt_tables[2].entries[0] == ((pool_base + 0x3000) | 0x27) &&
            npt_tables[2].entries[62] ==
                (UINT64_C(0x07c00000) | 0xe7 | NPT_TEST_NX) &&
            npt_tables[2].entries[63] == ((pool_base + 0x4000) | 0x27) &&
            npt_tables[2].entries[64] ==
                (UINT64_C(0x08000000) | 0xe7 | NPT_TEST_NX) &&
            npt_tables[2].entries[65] == ((pool_base + 0x5000) | 0x27) &&
            npt_tables[2].entries[66] ==
                (UINT64_C(0x08400000) | 0xe7 | NPT_TEST_NX) &&
            npt_tables[2].entries[256] == ((pool_base + 0x6000) | 0x27) &&
            npt_tables[2].entries[384] == ((pool_base + 0x7000) | 0x27));
    for (i = 0; i < LAPISID_PAGE_TABLE_ENTRY_COUNT; ++i) {
        const uint64_t page = UINT64_C(0x1000) * i;
        REQUIRE(npt_tables[4].entries[i] == (i < 256u ?
                ((UINT64_C(0x07e00000) + page) | 0x67 | NPT_TEST_NX) : 0));
        REQUIRE(npt_tables[5].entries[i] == (i < 16u ? 0 :
                ((UINT64_C(0x08200000) + page) | 0x67 | NPT_TEST_NX)));
    }
    REQUIRE(lapisid_npt_space_audit(&npt_test_space) == ok);
    REQUIRE(lapisid_npt_space_check_binding(&npt_test_space, &capability,
            &npt_other_ledger) == ok);
    REQUIRE(lapisid_npt_space_check_binding(&npt_test_space, &capability,
            &npt_ledger) == audit);
    REQUIRE(npt_lookup_is(&npt_test_space, UINT64_C(0x07eff000),
            LAPISID_MEMORY_WRITE, ok, UINT64_C(0x07eff000)) == 0);
    REQUIRE(npt_lookup_is(&npt_test_space, pool_base, LAPISID_MEMORY_READ,
            audit, 0) == 0);
    REQUIRE(npt_lookup_is(&npt_test_space, UINT64_C(0x07fff000),
            LAPISID_MEMORY_READ, audit, 0) == 0);
    REQUIRE(npt_lookup_is(&npt_test_space, UINT64_C(0x08000000),
            LAPISID_MEMORY_WRITE, ok, UINT64_C(0x08000000)) == 0);
    REQUIRE(npt_lookup_is(&npt_test_space, UINT64_C(0x081ff000),
            LAPISID_MEMORY_WRITE, ok, UINT64_C(0x081ff000)) == 0);
    REQUIRE(npt_lookup_is(&npt_test_space, UINT64_C(0x08200000),
            LAPISID_MEMORY_READ, audit, 0) == 0);
    REQUIRE(npt_lookup_is(&npt_test_space, UINT64_C(0x0820f000),
            LAPISID_MEMORY_READ, audit, 0) == 0);
    REQUIRE(npt_lookup_is(&npt_test_space, UINT64_C(0x08210000),
            LAPISID_MEMORY_WRITE, ok, UINT64_C(0x08210000)) == 0);
    npt_pool_setup();
    return 0;
}

static int test_npt_space_binding(void)
{
    static lapisid_table_location pool_copy[NPT_TEST_TABLES];
    const lapisid_status ok = LAPISID_STATUS_OK;
    const lapisid_status invalid = LAPISID_STATUS_INVALID_ARGUMENT;
    const lapisid_status audit = LAPISID_STATUS_AUDIT_REQUIRED;
    const lapisid_status unsupported = LAPISID_STATUS_UNSUPPORTED;
    const uint32_t shared = LAPISID_LP_INDEX_UNKNOWN;
    lapisid_svm_capability capability;
    lapisid_svm_capability legacy;
    lapisid_svm_capability sme;
    lapisid_svm_capability bad;
    lapisid_npt_space copy;
    lapisid_page_ledger moved;
    lapisid_protected_range ranges[2];
    lapisid_vmcb_control_layout layout;
    lapisid_vmcb_control_layout wrong;
    uint64_t saved;
    uint32_t lp;
    uint32_t i;
    REQUIRE(npt_build_fixture(NPT_TEST_NEEDED, &capability, &legacy) == 0);
    REQUIRE(lapisid_npt_space_check_binding(&npt_test_space, &capability,
            &npt_ledger) == ok);
    REQUIRE(lapisid_npt_space_check_binding(&npt_test_space, &legacy,
            &npt_ledger) == ok);
    REQUIRE(lapisid_npt_space_check_binding((const lapisid_npt_space *)0,
            &capability, &npt_ledger) == invalid);
    REQUIRE(lapisid_npt_space_check_binding(&npt_test_space,
            (const lapisid_svm_capability *)0, &npt_ledger) == invalid);
    REQUIRE(lapisid_npt_space_check_binding(&npt_test_space, &capability,
            (const lapisid_page_ledger *)0) == invalid);
    bad = capability;
    bad.asid_count = 1;
    REQUIRE(lapisid_npt_space_check_binding(&npt_test_space, &bad,
            &npt_ledger) == unsupported);
    copy = npt_test_space;
    copy.built = 0;
    REQUIRE(lapisid_npt_space_check_binding(&copy, &capability,
            &npt_ledger) == invalid);
    moved = npt_ledger;
    moved.initialized = 0;
    REQUIRE(lapisid_npt_space_check_binding(&npt_test_space, &capability,
            &moved) == invalid);
    /* The effective width differs (DOC5-03): 43 with memory encryption. */
    REQUIRE(npt_gate_capability(2, 0, LAPISID_SYSCFG_MEM_ENCRYPTION_MODE_EN,
            &sme) == 0);
    REQUIRE(lapisid_npt_space_check_binding(&npt_test_space, &sme,
            &npt_ledger) == audit);
    /* A table entry changed after build. */
    saved = npt_tables[7].entries[0];
    npt_tables[7].entries[0] = saved | UINT64_C(0x42);
    REQUIRE(lapisid_npt_space_check_binding(&npt_test_space, &capability,
            &npt_ledger) == audit);
    npt_tables[7].entries[0] = saved;

    /* The ledger changed after build, while the space's own audit still
     * passes: one table page more, a pool page released or given to
     * another owner, a table record with an LP index. */
    REQUIRE(lapisid_page_ledger_claim(&npt_ledger, UINT64_C(0x08050000), 1,
            LAPISID_PAGE_TRANSLATION_TABLE, shared) == ok);
    REQUIRE(lapisid_npt_space_audit(&npt_test_space) == ok);
    REQUIRE(lapisid_npt_space_check_binding(&npt_test_space, &capability,
            &npt_ledger) == audit);
    REQUIRE(lapisid_page_ledger_release(&npt_ledger, UINT64_C(0x08050000),
            LAPISID_PAGE_TRANSLATION_TABLE, shared) == ok);
    REQUIRE(lapisid_npt_space_check_binding(&npt_test_space, &capability,
            &npt_ledger) == ok);
    REQUIRE(lapisid_page_ledger_release(&npt_ledger, UINT64_C(0x0800f000),
            LAPISID_PAGE_TRANSLATION_TABLE, shared) == ok);
    REQUIRE(lapisid_npt_space_check_binding(&npt_test_space, &capability,
            &npt_ledger) == audit);
    REQUIRE(lapisid_page_ledger_claim(&npt_ledger, UINT64_C(0x0800f000), 1,
            LAPISID_PAGE_HYPERVISOR_IMAGE, shared) == ok);
    REQUIRE(lapisid_npt_space_check_binding(&npt_test_space, &capability,
            &npt_ledger) == audit);
    /* Also when another page takes its place as a table page, so the
     * count of table pages matches again. */
    REQUIRE(lapisid_page_ledger_claim(&npt_ledger, UINT64_C(0x08050000), 1,
            LAPISID_PAGE_TRANSLATION_TABLE, shared) == ok);
    REQUIRE(lapisid_page_ledger_audit(&npt_ledger) == ok);
    REQUIRE(lapisid_npt_space_check_binding(&npt_test_space, &capability,
            &npt_ledger) == audit);
    REQUIRE(lapisid_page_ledger_release(&npt_ledger, UINT64_C(0x08050000),
            LAPISID_PAGE_TRANSLATION_TABLE, shared) == ok);
    REQUIRE(lapisid_page_ledger_release(&npt_ledger, UINT64_C(0x0800f000),
            LAPISID_PAGE_HYPERVISOR_IMAGE, shared) == ok);
    REQUIRE(lapisid_page_ledger_claim(&npt_ledger, UINT64_C(0x0800f000), 1,
            LAPISID_PAGE_TRANSLATION_TABLE, shared) == ok);
    REQUIRE(lapisid_npt_space_check_binding(&npt_test_space, &capability,
            &npt_ledger) == ok);
    npt_records[3].logical_processor_index = 0;
    REQUIRE(lapisid_npt_space_check_binding(&npt_test_space, &capability,
            &npt_ledger) == audit);
    npt_records[3].logical_processor_index = shared;
    REQUIRE(lapisid_npt_space_check_binding(&npt_test_space, &capability,
            &npt_ledger) == ok);
    /* Another ledger with the same claims: bound alike when it is equal,
     * refused when it is VMX, at another width or over other ranges. */
    REQUIRE(npt_ledger_setup(&npt_other_ledger, npt_other_records,
            LAPISID_BACKEND_SVM, 48, NPT_TEST_NEEDED) == ok);
    REQUIRE(lapisid_npt_space_check_binding(&npt_test_space, &capability,
            &npt_other_ledger) == ok);
    REQUIRE(npt_ledger_setup(&npt_other_ledger, npt_other_records,
            LAPISID_BACKEND_VMX, 48, NPT_TEST_NEEDED) == ok);
    REQUIRE(lapisid_npt_space_check_binding(&npt_test_space, &capability,
            &npt_other_ledger) == audit);
    REQUIRE(npt_ledger_setup(&npt_other_ledger, npt_other_records,
            LAPISID_BACKEND_SVM, 52, NPT_TEST_NEEDED) == ok);
    REQUIRE(lapisid_npt_space_check_binding(&npt_test_space, &capability,
            &npt_other_ledger) == audit);
    ranges[0].base = NPT_TEST_POOL_PA;
    ranges[0].size = UINT64_C(0x00100000);
    ranges[1].base = UINT64_C(0x1000000000);
    ranges[1].size = UINT64_C(0x00008000);
    memset(&npt_other_ledger, 0, sizeof(npt_other_ledger));
    REQUIRE(lapisid_page_ledger_initialize(ranges, 2, LAPISID_BACKEND_SVM, 48,
            2, npt_other_records, NPT_TEST_RECORDS, &npt_other_ledger) == ok);
    for (i = 0; i < NPT_TEST_NEEDED; ++i)
        REQUIRE(lapisid_page_ledger_claim(&npt_other_ledger,
                NPT_TEST_POOL_PA + UINT64_C(0x1000) * i, 1,
                LAPISID_PAGE_TRANSLATION_TABLE, shared) == ok);
    REQUIRE(lapisid_npt_space_check_binding(&npt_test_space, &capability,
            &npt_other_ledger) == audit);
    /* A space whose description the audit accepts but which is not the
     * ledger's: range B dropped. */
    copy = npt_test_space;
    copy.protected_range_count = 1;
    copy.protected_ranges[1].base = 0;
    copy.protected_ranges[1].size = 0;
    REQUIRE(lapisid_npt_space_audit(&copy) == ok);
    REQUIRE(lapisid_npt_space_check_binding(&copy, &capability,
            &npt_ledger) == audit);
    /* ... or a third range added after range B. */
    copy = npt_test_space;
    copy.protected_range_count = 3;
    copy.protected_ranges[2].base = UINT64_C(0x2000000000);
    copy.protected_ranges[2].size = UINT64_C(0x1000);
    REQUIRE(lapisid_npt_space_audit(&copy) == ok);
    REQUIRE(lapisid_npt_space_check_binding(&copy, &capability,
            &npt_ledger) == audit);

    /* One VMCB layout per LP, every one with N_CR3 = the space's root:
     * each passes the control check and the ownership check for its own
     * LP only. */
    memset(&layout, 0, sizeof(layout));
    layout.vmcb_pa = UINT64_C(0x08020000);
    layout.msrpm_pa = UINT64_C(0x08030000);
    layout.iopm_pa = UINT64_C(0x08032000);
    layout.nested_cr3_pa = npt_test_space.root_pa;
    layout.guest_asid = 1;
    for (lp = 0; lp < 2u; ++lp) {
        wrong = layout;
        wrong.vmcb_pa = UINT64_C(0x08020000) + UINT64_C(0x1000) * lp;
        REQUIRE(lapisid_vmcb_initialize_control(&capability, &wrong,
                &vmcb_page) == ok);
        REQUIRE(lapisid_vmcb_check_control(&capability, &wrong,
                &vmcb_page) == ok);
        REQUIRE(lapisid_vmcb_check_npt_ownership(&capability, &npt_ledger,
                &npt_test_space, &wrong, lp) == ok);
        REQUIRE(lapisid_vmcb_check_npt_ownership(&legacy, &npt_ledger,
                &npt_test_space, &wrong, lp) == ok);
        REQUIRE(lapisid_vmcb_check_npt_ownership(&capability, &npt_ledger,
                &npt_test_space, &wrong, 1u - lp) == audit);
    }
    /* N_CR3 elsewhere: another table, unaligned, above the width, zero. */
    wrong = layout;
    wrong.nested_cr3_pa = npt_pool[1].physical_address;
    REQUIRE(lapisid_vmcb_check_npt_ownership(&capability, &npt_ledger,
            &npt_test_space, &wrong, 0) == audit);
    wrong.nested_cr3_pa = NPT_TEST_POOL_PA + UINT64_C(0x800);
    REQUIRE(lapisid_vmcb_check_npt_ownership(&capability, &npt_ledger,
            &npt_test_space, &wrong, 0) == invalid);
    wrong.nested_cr3_pa = UINT64_C(1) << 48;
    REQUIRE(lapisid_vmcb_check_npt_ownership(&capability, &npt_ledger,
            &npt_test_space, &wrong, 0) == invalid);
    wrong.nested_cr3_pa = 0;
    REQUIRE(lapisid_vmcb_check_npt_ownership(&capability, &npt_ledger,
            &npt_test_space, &wrong, 0) == invalid);
    /* The VMCB on a table page, a free page, unprotected memory; the
     * MSRPM on a free page; the IOPM not at its claim's start. */
    wrong = layout;
    wrong.vmcb_pa = npt_pool[2].physical_address;
    REQUIRE(lapisid_vmcb_check_npt_ownership(&capability, &npt_ledger,
            &npt_test_space, &wrong, 0) == audit);
    wrong.vmcb_pa = UINT64_C(0x08040000);
    REQUIRE(lapisid_vmcb_check_npt_ownership(&capability, &npt_ledger,
            &npt_test_space, &wrong, 0) == audit);
    wrong.vmcb_pa = UINT64_C(0x09000000);
    REQUIRE(lapisid_vmcb_check_npt_ownership(&capability, &npt_ledger,
            &npt_test_space, &wrong, 0) == audit);
    wrong = layout;
    wrong.msrpm_pa = UINT64_C(0x08040000);
    REQUIRE(lapisid_vmcb_check_npt_ownership(&capability, &npt_ledger,
            &npt_test_space, &wrong, 0) == audit);
    wrong = layout;
    wrong.iopm_pa = UINT64_C(0x08033000);
    REQUIRE(lapisid_vmcb_check_npt_ownership(&capability, &npt_ledger,
            &npt_test_space, &wrong, 0) == audit);
    /* A layout initialize_control would refuse: INVALID_ARGUMENT, but a
     * capability the gate could not produce is UNSUPPORTED first. */
    wrong = layout;
    wrong.guest_asid = 0;
    REQUIRE(lapisid_vmcb_check_npt_ownership(&capability, &npt_ledger,
            &npt_test_space, &wrong, 0) == invalid);
    wrong.guest_asid = capability.asid_count;
    REQUIRE(lapisid_vmcb_check_npt_ownership(&capability, &npt_ledger,
            &npt_test_space, &wrong, 0) == invalid);
    REQUIRE(lapisid_vmcb_check_npt_ownership(&bad, &npt_ledger,
            &npt_test_space, &wrong, 0) == unsupported);
    wrong = layout;
    wrong.msrpm_pa = UINT64_C(0x08031000); /* overlaps the IOPM */
    REQUIRE(lapisid_vmcb_check_npt_ownership(&capability, &npt_ledger,
            &npt_test_space, &wrong, 0) == invalid);
    /* The binding is checked first after the layout: an unbuilt or changed
     * space, a damaged ledger or another width refuse every layout. */
    copy = npt_test_space;
    copy.built = 0;
    REQUIRE(lapisid_vmcb_check_npt_ownership(&capability, &npt_ledger, &copy,
            &layout, 0) == invalid);
    npt_tables[0].entries[1] ^= UINT64_C(0x8);
    REQUIRE(lapisid_vmcb_check_npt_ownership(&capability, &npt_ledger,
            &npt_test_space, &layout, 0) == audit);
    npt_tables[0].entries[1] ^= UINT64_C(0x8);
    REQUIRE(lapisid_vmcb_check_npt_ownership(&sme, &npt_ledger,
            &npt_test_space, &layout, 0) == audit);
    REQUIRE(lapisid_vmcb_check_npt_ownership(&capability, &npt_other_ledger,
            &npt_test_space, &layout, 0) == audit);
    /* A ledger with every claim of the fixture whose range B keeps its size
     * but lies at 0C000000h, inside region 1, which this space maps: the
     * ranges' bases are compared, not only their count and sizes. */
    REQUIRE(npt_ledger_setup_ranges(&npt_other_ledger, npt_other_records,
            LAPISID_BACKEND_SVM, 48, NPT_TEST_NEEDED, UINT64_C(0x0c000000),
            UINT64_C(0x00010000)) == ok);
    REQUIRE(lapisid_npt_space_check_binding(&npt_test_space, &capability,
            &npt_other_ledger) == audit);
    REQUIRE(lapisid_vmcb_check_npt_ownership(&capability, &npt_other_ledger,
            &npt_test_space, &layout, 0) == audit);
    REQUIRE(npt_lookup_is(&npt_test_space, UINT64_C(0x0c000000),
            LAPISID_MEMORY_WRITE, ok, UINT64_C(0x0c000000)) == 0);
    /* The order of the refusals: a layout initialize_control would refuse
     * is INVALID_ARGUMENT before a binding that fails; in the binding the
     * space's audit comes before the ledger's. */
    wrong = layout;
    wrong.guest_asid = 0;
    npt_tables[7].entries[0] ^= UINT64_C(0x2);
    REQUIRE(lapisid_npt_space_check_binding(&npt_test_space, &capability,
            &npt_ledger) == audit);
    REQUIRE(lapisid_vmcb_check_npt_ownership(&capability, &npt_ledger,
            &npt_test_space, &wrong, 0) == invalid);
    moved = npt_ledger;
    moved.initialized = 0;
    REQUIRE(lapisid_npt_space_check_binding(&npt_test_space, &capability,
            &moved) == audit);
    npt_tables[7].entries[0] ^= UINT64_C(0x2);
    REQUIRE(lapisid_npt_space_check_binding(&npt_test_space, &capability,
            &moved) == invalid);
    copy = npt_test_space;
    copy.built = 0;
    REQUIRE(npt_records[100].owner == LAPISID_PAGE_FREE);
    npt_records[100].owner = 9;
    REQUIRE(lapisid_npt_space_check_binding(&npt_test_space, &capability,
            &npt_ledger) == audit);
    REQUIRE(lapisid_npt_space_check_binding(&copy, &capability,
            &npt_ledger) == invalid);
    npt_records[100].owner = LAPISID_PAGE_FREE;
    REQUIRE(lapisid_npt_space_check_binding(&npt_test_space, &capability,
            &npt_ledger) == ok);
    /* A second VMCB for LP 1 written behind the API: the ledger audit inside
     * the binding refuses LP 0's layout too. */
    REQUIRE(npt_records[0x22].owner == LAPISID_PAGE_FREE);
    npt_records[0x22].owner = LAPISID_PAGE_CONTROL_PAGE;
    npt_records[0x22].claim_pages = 1;
    npt_records[0x22].logical_processor_index = 1;
    REQUIRE(lapisid_page_ledger_check_claim(&npt_ledger, UINT64_C(0x08020000),
            LAPISID_PAGE_CONTROL_PAGE, 0, 1) == ok);
    REQUIRE(lapisid_vmcb_check_npt_ownership(&capability, &npt_ledger,
            &npt_test_space, &layout, 0) == audit);
    npt_records[0x22].owner = LAPISID_PAGE_FREE;
    npt_records[0x22].claim_pages = 0;
    npt_records[0x22].logical_processor_index = shared;
    REQUIRE(lapisid_vmcb_check_npt_ownership(&capability, &npt_ledger,
            &npt_test_space, &layout, 0) == ok);
    REQUIRE(lapisid_vmcb_check_npt_ownership((const lapisid_svm_capability *)0,
            &npt_ledger, &npt_test_space, &layout, 0) == invalid);
    REQUIRE(lapisid_vmcb_check_npt_ownership(&capability,
            (const lapisid_page_ledger *)0, &npt_test_space, &layout, 0) ==
            invalid);
    REQUIRE(lapisid_vmcb_check_npt_ownership(&capability, &npt_ledger,
            (const lapisid_npt_space *)0, &layout, 0) == invalid);
    REQUIRE(lapisid_vmcb_check_npt_ownership(&capability, &npt_ledger,
            &npt_test_space, (const lapisid_vmcb_control_layout *)0, 0) ==
            invalid);

    /* A spare pool page moved off the ledger's table pages: the audit
     * accepts the description, the binding does not. */
    REQUIRE(npt_build_fixture(NPT_TEST_TABLES, &capability, &legacy) == 0);
    REQUIRE(lapisid_npt_space_check_binding(&npt_test_space, &capability,
            &npt_ledger) == ok);
    npt_pool[23].physical_address = UINT64_C(0x08050000);
    REQUIRE(lapisid_npt_space_audit(&npt_test_space) == ok);
    REQUIRE(lapisid_npt_space_check_binding(&npt_test_space, &capability,
            &npt_ledger) == audit);
    npt_pool[23].physical_address = NPT_TEST_POOL_PA + UINT64_C(0x17000);
    REQUIRE(lapisid_npt_space_check_binding(&npt_test_space, &capability,
            &npt_ledger) == ok);

    /* lapisid_page_ledger_check_table_pool on its own. */
    memcpy(pool_copy, npt_pool, sizeof(pool_copy));
    REQUIRE(lapisid_page_ledger_check_table_pool(&npt_ledger, pool_copy,
            NPT_TEST_TABLES) == ok);
    REQUIRE(lapisid_page_ledger_check_table_pool(&npt_ledger, pool_copy,
            NPT_TEST_TABLES - 1u) == audit);
    REQUIRE(lapisid_page_ledger_check_table_pool(&npt_ledger, pool_copy + 1,
            NPT_TEST_TABLES - 1u) == audit);
    REQUIRE(lapisid_page_ledger_check_table_pool((const lapisid_page_ledger *)0,
            pool_copy, NPT_TEST_TABLES) == invalid);
    REQUIRE(lapisid_page_ledger_check_table_pool(&npt_ledger,
            (const lapisid_table_location *)0, NPT_TEST_TABLES) == invalid);
    REQUIRE(lapisid_page_ledger_check_table_pool(&npt_ledger, pool_copy, 0) ==
            invalid);
    REQUIRE(lapisid_page_ledger_check_table_pool(&moved, pool_copy,
            NPT_TEST_TABLES) == invalid);
    pool_copy[23].physical_address += UINT64_C(0x10);
    REQUIRE(lapisid_page_ledger_check_table_pool(&npt_ledger, pool_copy,
            NPT_TEST_TABLES) == invalid);
    pool_copy[23].physical_address = pool_copy[22].physical_address;
    REQUIRE(lapisid_page_ledger_check_table_pool(&npt_ledger, pool_copy,
            NPT_TEST_TABLES) == invalid);
    pool_copy[23].physical_address = pool_copy[21].physical_address;
    REQUIRE(lapisid_page_ledger_check_table_pool(&npt_ledger, pool_copy,
            NPT_TEST_TABLES) == invalid);
    pool_copy[23].physical_address = UINT64_C(0x08030000); /* MSRPM */
    REQUIRE(lapisid_page_ledger_check_table_pool(&npt_ledger, pool_copy,
            NPT_TEST_TABLES) == audit);
    pool_copy[23].physical_address = UINT64_C(0x08031000); /* its 2nd page */
    REQUIRE(lapisid_page_ledger_check_table_pool(&npt_ledger, pool_copy,
            NPT_TEST_TABLES) == audit);
    pool_copy[23].physical_address = UINT64_C(0x09000000); /* no range */
    REQUIRE(lapisid_page_ledger_check_table_pool(&npt_ledger, pool_copy,
            NPT_TEST_TABLES) == audit);
    pool_copy[23] = npt_pool[23];
    npt_records[100].owner = 9;
    REQUIRE(lapisid_page_ledger_check_table_pool(&npt_ledger, pool_copy,
            NPT_TEST_TABLES) == audit);
    npt_records[100].owner = LAPISID_PAGE_FREE;
    REQUIRE(lapisid_page_ledger_check_table_pool(&npt_ledger, pool_copy,
            NPT_TEST_TABLES) == ok);
    /* It reads only the physical addresses, never the tables. */
    for (i = 0; i < NPT_TEST_TABLES; ++i)
        pool_copy[i].table = (lapisid_translation_table *)0;
    REQUIRE(lapisid_page_ledger_check_table_pool(&npt_ledger, pool_copy,
            NPT_TEST_TABLES) == ok);
    return 0;
}

/* The design B launch rendezvous (docs/18 section 9.4, step 3) over the NPT
 * fixture's two LPs: each LP's own VMCB, the shared MSRPM and IOPM, and
 * N_CR3 = the space's root. */
static lapisid_vmcb launch_vmcbs[2];
static lapisid_vmcb launch_vmcbs_before[2];
static lapisid_lp_state launch_states[2];
static lapisid_lp_state launch_states_before[2];
static lapisid_lp_state launch_many_states[LAPISID_LP_MAX_COUNT + 1u];
static lapisid_page_record launch_records_before[NPT_TEST_RECORDS];
static unsigned char launch_ledger_before[sizeof(lapisid_page_ledger)];
static uint8_t launch_policy = 0x5a;
/* The launch fixture's host PAT (docs/18 section 13); the region count and
 * the descriptor count of the memory map fixture further below
 * (SOURCES_TEST_REGIONS, SOURCES_TEST_DESCRIPTORS); the tables its space
 * takes; and the table pages of the launch ledger and pool, two more than
 * that for the variants that map more. */
static const uint64_t launch_pat = LAPISID_NPT_HOST_PAT_EXAMPLE;
#define LAUNCH_TEST_REGIONS 17u
#define LAUNCH_TEST_DESCRIPTORS 24u
#define LAUNCH_TEST_TABLES 26u
#define LAUNCH_TEST_POOL 28u
/* The launch evidence (vmcb.h), kept apart from the gate, MTRR, firmware
 * and memory map fixtures' globals, which later cases change: the
 * profile, the SVM captures of the capability and of the legacy capability
 * (FlushByAsid clear), the MTRR captures, both firmware lists with room for
 * one entry more, the memory map with room to spare, room for one device
 * cut more than npt_sources.h takes, and the ACPI snapshot: the RSDP, the
 * XSDT with room for 257 entries, four table slots, the records of the
 * XSDT and of four tables, and the snapshot record. The MADT is table
 * LAUNCH_ACPI_MADT. */
#define LAUNCH_ACPI_TABLES 5u
#define LAUNCH_ACPI_SLOT 128u
#define LAUNCH_ACPI_MADT 2u
typedef struct {
    lapisid_cpuid_reference_profile profile;
    lapisid_svm_lp_capture svm[2];
    lapisid_svm_lp_capture svm_legacy[2];
    lapisid_mtrr_lp_capture mtrr[2];
    lapisid_firmware_processor mp[3];
    lapisid_madt_processor madt[3];
    lapisid_memory_descriptor map[LAUNCH_TEST_DESCRIPTORS + 8u];
    lapisid_npt_device_cut cuts[LAPISID_NPT_SOURCES_MAX_DEVICE_CUTS + 1u];
    uint8_t rsdp[40];
    uint8_t xsdt[36u + 8u * ACPI_TEST_ENTRIES];
    uint8_t acpi_bytes[LAUNCH_ACPI_TABLES - 1u][LAUNCH_ACPI_SLOT];
    lapisid_acpi_table tables[LAUNCH_ACPI_TABLES];
    lapisid_acpi_snapshot acpi;
} launch_platform;
static launch_platform launch_data;
static launch_platform launch_data_good;
static launch_platform launch_data_before;
static lapisid_svm_launch_evidence launch_evidence;
static lapisid_svm_launch_evidence launch_legacy_evidence;
static lapisid_svm_launch_evidence launch_evidences_before[2];
/* The map and the zones the launch check builds from that evidence, as
 * the fixture expects them. */
static lapisid_mtrr_map launch_map;
static lapisid_memory_zones launch_zones;

/* The snapshot's pointers into launch_data, where a copy of
 * launch_data_good leaves them pointing into that copy: the RSDP, the XSDT
 * as table 0 and slot j - 1 as table j. */
static void launch_acpi_point(void)
{
    uint32_t j;
    launch_data.acpi.rsdp = launch_data.rsdp;
    launch_data.acpi.tables = launch_data.tables;
    launch_data.tables[0].bytes = launch_data.xsdt;
    for (j = 1; j < LAUNCH_ACPI_TABLES; ++j)
        launch_data.tables[j].bytes = launch_data.acpi_bytes[j - 1u];
}

/* Back to the evidence as the fixture made it: no device cut. */
static void launch_evidence_reset(void)
{
    memcpy(&launch_data, &launch_data_good, sizeof(launch_data));
    launch_acpi_point();
    launch_evidence.profile = &launch_data.profile;
    launch_evidence.svm_captures = launch_data.svm;
    launch_evidence.mtrr_captures = launch_data.mtrr;
    launch_evidence.processors = launch_data.mp;
    launch_evidence.madt_processors = launch_data.madt;
    launch_evidence.descriptors = launch_data.map;
    launch_evidence.device_cuts = launch_data.cuts;
    launch_evidence.acpi = &launch_data.acpi;
    launch_evidence.processor_count = 2;
    launch_evidence.madt_processor_count = 2;
    launch_evidence.descriptor_count = LAUNCH_TEST_DESCRIPTORS;
    launch_evidence.device_cut_count = 0;
    launch_legacy_evidence = launch_evidence;
    launch_legacy_evidence.svm_captures = launch_data.svm_legacy;
}

/* The snapshot's MADT made from the evidence's MADT list: its first
 * madt_processor_count entries in order, each as a structure of its type,
 * then a Multiprocessor Wakeup structure when wakeup is 1. The MADT's
 * record takes the new length; the XSDT names it as before. */
static int launch_acpi_madt(uint32_t wakeup)
{
    uint32_t k;
    madt_begin();
    for (k = 0; k < launch_evidence.madt_processor_count; ++k) {
        const lapisid_madt_processor *processor = &launch_data.madt[k];
        if (processor->type == LAPISID_MADT_TYPE_LOCAL_X2APIC)
            madt_add_x2apic(processor->apic_id, processor->flags);
        else
            madt_add_local_apic(processor->apic_id, processor->flags);
    }
    if (wakeup != 0)
        madt_add(0x10, 16);
    madt_seal();
    REQUIRE(madt_test_length <= LAUNCH_ACPI_SLOT);
    memcpy(launch_data.acpi_bytes[LAUNCH_ACPI_MADT - 1u], madt_test.bytes,
           madt_test_length);
    launch_data.tables[LAUNCH_ACPI_MADT].length = madt_test_length;
    return 0;
}

/* The launch evidence's ACPI snapshot, in launch_data: the RSDP and the
 * XSDT at ACPI_TEST_XSDT_PA naming "FACP" (40 bytes), the MADT of the
 * evidence's MADT list and "HPET" (56 bytes), table j at acpi_test_pa(j).
 * The fixture's values, none from a real table. */
static int launch_acpi_fixture(void)
{
    uint64_t entries[3];
    uint32_t j;
    memset(launch_data.rsdp, 0, sizeof(launch_data.rsdp));
    memset(launch_data.xsdt, 0, sizeof(launch_data.xsdt));
    memset(launch_data.acpi_bytes, 0, sizeof(launch_data.acpi_bytes));
    memset(launch_data.tables, 0, sizeof(launch_data.tables));
    memset(&launch_data.acpi, 0, sizeof(launch_data.acpi));
    launch_acpi_point();
    for (j = 1; j <= 3u; ++j) {
        entries[j - 1u] = acpi_test_pa(j);
        launch_data.tables[j].physical_address = entries[j - 1u];
    }
    acpi_header(launch_data.acpi_bytes[0], "FACP", 40);
    launch_data.tables[1].length = 40;
    REQUIRE(launch_acpi_madt(0) == 0);
    acpi_header(launch_data.acpi_bytes[2], "HPET", 56);
    launch_data.tables[3].length = 56;
    acpi_xsdt_build(launch_data.xsdt, entries, 3);
    launch_data.tables[0].physical_address = ACPI_TEST_XSDT_PA;
    launch_data.tables[0].length = 60;
    acpi_rsdp_build(launch_data.rsdp, ACPI_TEST_XSDT_PA);
    launch_data.acpi.rsdp_length = 36;
    launch_data.acpi.table_count = 4;
    return 0;
}

/* A fourth table of 48 bytes named signature, at acpi_test_pa(4), which
 * the XSDT names last. */
static void launch_acpi_add(const char *signature)
{
    uint64_t entries[4];
    uint32_t j;
    for (j = 0; j < 4u; ++j)
        entries[j] = acpi_test_pa(j + 1u);
    acpi_header(launch_data.acpi_bytes[3], signature, 48);
    launch_data.tables[4].physical_address = entries[3];
    launch_data.tables[4].length = 48;
    acpi_xsdt_build(launch_data.xsdt, entries, 4);
    launch_data.tables[0].length = 68;
    launch_data.acpi.table_count = 5;
}

/* Defined after the MTRR and memory map fixtures, which they use: the
 * launch test's evidence, its space, built from the region list the memory
 * map fixture gives, and both. */
static int launch_evidence_fixture(uint32_t encryption, uint32_t x2apic,
                                   lapisid_svm_capability *capability,
                                   lapisid_svm_capability *legacy);
static int launch_space_build(uint32_t variant,
                              const lapisid_svm_capability *capability);
static int launch_space_fixture(uint32_t variant, uint32_t x2apic,
                                lapisid_svm_capability *capability,
                                lapisid_svm_capability *legacy);

/* LP lp's own step 2 from a junk page: initialize, then the control check. */
static int launch_vmcb_ready(const lapisid_svm_capability *capability,
                             const lapisid_vmcb_control_layout *layouts,
                             uint32_t lp)
{
    memset(&launch_vmcbs[lp], 0xa5, sizeof(launch_vmcbs[lp]));
    REQUIRE(lapisid_vmcb_initialize_control(capability, &layouts[lp],
            &launch_vmcbs[lp]) == LAPISID_STATUS_OK);
    REQUIRE(lapisid_vmcb_check_control(capability, &layouts[lp],
            &launch_vmcbs[lp]) == LAPISID_STATUS_OK);
    return 0;
}

/* A fresh two-LP group of backend at root; the LPs in prepared_mask are
 * marked PREPARED with their layout's VMCB as control page. */
static int launch_group(lapisid_lp_group *group, lapisid_backend backend,
                        uint64_t root, uint32_t prepared_mask,
                        const lapisid_vmcb_control_layout *layouts)
{
    uint32_t lp;
    REQUIRE(lapisid_lp_group_initialize(launch_states, 2, backend,
            &launch_policy, root, group) == LAPISID_STATUS_OK);
    for (lp = 0; lp < 2u; ++lp) {
        if (((prepared_mask >> lp) & 1u) != 0u)
            REQUIRE(lapisid_lp_group_mark_prepared(group, lp,
                    layouts[lp].vmcb_pa) == LAPISID_STATUS_OK);
    }
    return 0;
}

/* Both LPs ran step 2 (initialize, control and ownership checks) and were
 * marked PREPARED in a fresh SVM group rooted at the space's root. */
static int launch_setup(const lapisid_svm_capability *capability,
                        lapisid_vmcb_control_layout *layouts,
                        const lapisid_vmcb **vmcbs, lapisid_lp_group *group)
{
    uint32_t lp;
    for (lp = 0; lp < 2u; ++lp) {
        memset(&layouts[lp], 0, sizeof(layouts[lp]));
        layouts[lp].vmcb_pa = UINT64_C(0x08020000) + UINT64_C(0x1000) * lp;
        layouts[lp].msrpm_pa = UINT64_C(0x08030000);
        layouts[lp].iopm_pa = UINT64_C(0x08032000);
        layouts[lp].nested_cr3_pa = npt_test_space.root_pa;
        layouts[lp].guest_asid = 1;
        REQUIRE(launch_vmcb_ready(capability, layouts, lp) == 0);
        REQUIRE(lapisid_vmcb_check_npt_ownership(capability, &npt_ledger,
                &npt_test_space, &layouts[lp], lp) == LAPISID_STATUS_OK);
        vmcbs[lp] = &launch_vmcbs[lp];
    }
    return launch_group(group, LAPISID_BACKEND_SVM, npt_test_space.root_pa,
                        3u, layouts);
}

/* lapisid_vmcb_check_launch with evidence and pat returns status. OK
 * writes nothing; a refusal changes only the group's failure record, to
 * failed_lp and status, with the group ROLLBACK_REQUIRED. The VMCBs, LP
 * records, ledger, its records, the space, its tables, its regions and the
 * evidence are only read. */
static int launch_expect_with(const lapisid_svm_capability *capability,
    const lapisid_page_ledger *ledger, const lapisid_npt_space *space,
    const lapisid_svm_launch_evidence *evidence, uint64_t pat,
    const lapisid_vmcb_control_layout *layouts,
    const lapisid_vmcb *const *vmcbs, uint32_t count, lapisid_lp_group *group,
    lapisid_status status, uint32_t failed_lp)
{
    static lapisid_npt_region regions_before[LAPISID_NPT_MAX_REGIONS + 1u];
    lapisid_lp_group expected;
    memcpy(&expected, group, sizeof(expected));
    memcpy(launch_vmcbs_before, launch_vmcbs, sizeof(launch_vmcbs));
    memcpy(launch_states_before, launch_states, sizeof(launch_states));
    memcpy(launch_records_before, npt_records, sizeof(npt_records));
    memcpy(launch_ledger_before, &npt_ledger, sizeof(launch_ledger_before));
    memcpy(npt_tables_before, npt_tables, sizeof(npt_tables_before));
    memcpy(npt_space_before, &npt_test_space, sizeof(npt_space_before));
    memcpy(regions_before, npt_regions, sizeof(regions_before));
    memcpy(&launch_data_before, &launch_data, sizeof(launch_data_before));
    memcpy(&launch_evidences_before[0], &launch_evidence,
           sizeof(launch_evidence));
    memcpy(&launch_evidences_before[1], &launch_legacy_evidence,
           sizeof(launch_legacy_evidence));
    if (status != LAPISID_STATUS_OK) {
        expected.phase = LAPISID_LP_GROUP_ROLLBACK_REQUIRED;
        expected.failed_logical_processor = failed_lp;
        expected.launch_failure = status;
    }
    REQUIRE(lapisid_vmcb_check_launch(capability, ledger, space, evidence, pat,
            layouts, vmcbs, count, group) == status);
    REQUIRE(memcmp(group, &expected, sizeof(expected)) == 0);
    REQUIRE(memcmp(launch_vmcbs_before, launch_vmcbs, sizeof(launch_vmcbs)) == 0);
    REQUIRE(memcmp(launch_states_before, launch_states, sizeof(launch_states)) == 0);
    REQUIRE(memcmp(launch_records_before, npt_records, sizeof(npt_records)) == 0);
    REQUIRE(memcmp(launch_ledger_before, &npt_ledger, sizeof(launch_ledger_before)) == 0);
    REQUIRE(memcmp(npt_tables_before, npt_tables, sizeof(npt_tables)) == 0);
    REQUIRE(memcmp(npt_space_before, &npt_test_space, sizeof(npt_space_before)) == 0);
    REQUIRE(memcmp(regions_before, npt_regions, sizeof(regions_before)) == 0);
    REQUIRE(memcmp(&launch_data_before, &launch_data, sizeof(launch_data)) == 0);
    REQUIRE(memcmp(&launch_evidences_before[0], &launch_evidence,
                   sizeof(launch_evidence)) == 0);
    REQUIRE(memcmp(&launch_evidences_before[1], &launch_legacy_evidence,
                   sizeof(launch_legacy_evidence)) == 0);
    return 0;
}

/* The same with the fixture's evidence for capability and host PAT. */
static int launch_expect(const lapisid_svm_capability *capability,
    const lapisid_page_ledger *ledger, const lapisid_npt_space *space,
    const lapisid_vmcb_control_layout *layouts,
    const lapisid_vmcb *const *vmcbs, uint32_t count, lapisid_lp_group *group,
    lapisid_status status, uint32_t failed_lp)
{
    return launch_expect_with(capability, ledger, space, &launch_evidence,
                              launch_pat, layouts, vmcbs, count, group, status,
                              failed_lp);
}

/* The same with the legacy capability's evidence. */
static int launch_expect_legacy(const lapisid_svm_capability *capability,
    const lapisid_vmcb_control_layout *layouts,
    const lapisid_vmcb *const *vmcbs, lapisid_lp_group *group,
    lapisid_status status, uint32_t failed_lp)
{
    return launch_expect_with(capability, &npt_ledger, &npt_test_space,
                              &launch_legacy_evidence, launch_pat, layouts,
                              vmcbs, 2, group, status, failed_lp);
}

/* After a refused launch no LP can be marked active, and the rollback
 * releases every LP that reported, the highest index first. */
static int launch_rolls_back(lapisid_lp_group *group, uint32_t reported_mask)
{
    lp_cleanup_log log;
    size_t released = 0;
    uint32_t lp;
    memset(&log, 0, sizeof(log));
    log.fail_index = UINT32_MAX;
    REQUIRE(lapisid_lp_group_mark_active(group, 0) ==
            LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_lp_group_mark_active(group, 1) ==
            LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_lp_group_rollback(group, record_lp_cleanup, &log) ==
            LAPISID_STATUS_OK);
    REQUIRE(group->phase == LAPISID_LP_GROUP_ROLLED_BACK &&
            group->prepared_count == 0 && group->active_count == 0);
    for (lp = 2u; lp > 0; --lp) {
        if (((reported_mask >> (lp - 1u)) & 1u) != 0u) {
            REQUIRE(released < log.count && log.visited[released] == lp - 1u);
            released++;
        }
    }
    REQUIRE(log.count == released);
    for (lp = 0; lp < 2u; ++lp)
        REQUIRE(launch_states[lp].phase == LAPISID_LP_EMPTY);
    return 0;
}

/* lapisid_npt_sources_check on the inputs the launch check gives it: the
 * zones built from the evidence's captures, the fixture's map, the ledger,
 * the evidence's memory map and device cuts and the space's regions. It
 * returns status with reason and index. */
static int launch_sources_are(const lapisid_svm_capability *capability,
                              lapisid_status status,
                              lapisid_npt_sources_reason reason,
                              uint32_t index)
{
    lapisid_memory_zones zones;
    lapisid_memory_zones_report zones_report;
    lapisid_npt_sources_report report;
    REQUIRE(lapisid_memory_zones_build(capability,
            launch_evidence.svm_captures, launch_evidence.mtrr_captures, 2,
            &zones, &zones_report) == LAPISID_STATUS_OK);
    report.reason = (lapisid_npt_sources_reason)99;
    report.index = UINT32_C(0x1234);
    REQUIRE(lapisid_npt_sources_check(capability, &zones, &launch_map,
            &npt_ledger, launch_evidence.descriptors,
            launch_evidence.descriptor_count, launch_evidence.device_cuts,
            launch_evidence.device_cut_count, npt_test_space.regions,
            npt_test_space.region_count, &report) == status);
    REQUIRE(report.reason == reason && report.index == index);
    return 0;
}

/* lapisid_memory_zones_build on the evidence's captures refuses them with
 * reason against lp. */
static int launch_zones_refuse(const lapisid_svm_capability *capability,
                               lapisid_memory_zones_reason reason,
                               uint32_t lp)
{
    lapisid_memory_zones zones;
    lapisid_memory_zones_report report;
    REQUIRE(lapisid_memory_zones_build(capability,
            launch_evidence.svm_captures, launch_evidence.mtrr_captures, 2,
            &zones, &report) == LAPISID_STATUS_AUDIT_REQUIRED);
    REQUIRE(report.reason == reason && report.logical_processor_index == lp);
    return 0;
}

static int test_vmcb_check_launch(void)
{
    static const uint8_t wrong_flush[3] = {0x00, 0x01, 0x07};
    const lapisid_status ok = LAPISID_STATUS_OK;
    const lapisid_status invalid = LAPISID_STATUS_INVALID_ARGUMENT;
    const lapisid_status audit = LAPISID_STATUS_AUDIT_REQUIRED;
    const lapisid_status unsupported = LAPISID_STATUS_UNSUPPORTED;
    const lapisid_status absent = LAPISID_STATUS_NOT_INITIALIZED;
    const uint32_t unknown = LAPISID_LP_INDEX_UNKNOWN;
    const uint32_t shared = LAPISID_LP_INDEX_UNKNOWN;
    static lapisid_mtrr_map start_map;
    lapisid_svm_capability capability;
    lapisid_svm_capability legacy;
    lapisid_svm_capability bad;
    lapisid_svm_capability sme;
    lapisid_svm_launch_evidence holes;
    lapisid_acpi_snapshot hole_acpi;
    lapisid_vmcb_control_layout layouts[2];
    const lapisid_vmcb *vmcbs[2];
    lapisid_lp_group group;
    lapisid_lp_group before;
    lapisid_npt_space copy;
    lapisid_page_ledger moved;
    uint8_t other_policy = 0xa5;
    uint64_t saved;
    uint32_t lp;
    uint32_t i;
    /* The evidence record as vmcb.h states it: eight pointers and four
     * counts, no padding. */
    REQUIRE(sizeof(lapisid_svm_launch_evidence) ==
            8u * sizeof(void *) + 4u * sizeof(uint32_t) &&
            sizeof(lapisid_svm_launch_evidence) == 80);
    /* The evidence of two LPs, both in x2APIC mode, with the memory map
     * fixture and no device cut; the space of the regions that map gives;
     * the example host PAT (PA0 WB, PA1 WC). */
    REQUIRE(launch_space_fixture(0, 1, &capability, &legacy) == 0);
    REQUIRE(npt_test_space.root_pa == NPT_TEST_POOL_PA &&
            npt_test_space.region_count == LAUNCH_TEST_REGIONS &&
            launch_map.x2apic_mode == 1);
    REQUIRE(launch_sources_are(&capability, ok, LAPISID_NPT_SOURCES_OK,
            LAPISID_NPT_SOURCES_INDEX_NONE) == 0);
    memcpy(&start_map, &launch_map, sizeof(start_map));

    /* Both LPs prepared from one space with the lab capability: OK without
     * a write. Each VMCB names the root as N_CR3 (0B0h) and holds the first
     * flush 03h (05Ch); then every LP may be marked active. */
    REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
    REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space, layouts,
            vmcbs, 2, &group, ok, 0) == 0);
    for (lp = 0; lp < 2u; ++lp) {
        REQUIRE(launch_vmcbs[lp].bytes[0x05c] == 0x03);
        for (i = 0; i < 8u; ++i)
            REQUIRE(launch_vmcbs[lp].bytes[0x0b0 + i] ==
                    (uint8_t)(NPT_TEST_POOL_PA >> (8u * i)));
    }
    REQUIRE(lapisid_lp_group_mark_active(&group, 0) == ok);
    REQUIRE(lapisid_lp_group_mark_active(&group, 1) == ok);
    REQUIRE(group.phase == LAPISID_LP_GROUP_ACTIVE);
    /* A second launch of a running group is refused and rolls it back. */
    REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space, layouts,
            vmcbs, 2, &group, audit, unknown) == 0);
    REQUIRE(launch_rolls_back(&group, 3u) == 0);

    /* Without FlushByAsid the first flush is 01h, which passes with the
     * captures the legacy capability came from; under the lab capability
     * 01h is not the first flush. VMCBs with 03h fail the legacy
     * capability's control check. */
    REQUIRE(launch_setup(&legacy, layouts, vmcbs, &group) == 0);
    REQUIRE(launch_vmcbs[0].bytes[0x05c] == 0x01 &&
            launch_vmcbs[1].bytes[0x05c] == 0x01);
    REQUIRE(launch_expect_legacy(&legacy, layouts, vmcbs, &group, ok, 0) == 0);
    REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space, layouts,
            vmcbs, 2, &group, audit, 0) == 0);
    REQUIRE(launch_rolls_back(&group, 3u) == 0);
    REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
    REQUIRE(launch_expect_legacy(&legacy, layouts, vmcbs, &group, audit,
            0) == 0);
    REQUIRE(launch_rolls_back(&group, 3u) == 0);

    /* No group: refused, and nothing anywhere is written. */
    REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
    memcpy(&before, &group, sizeof(before));
    memcpy(launch_vmcbs_before, launch_vmcbs, sizeof(launch_vmcbs));
    memcpy(launch_states_before, launch_states, sizeof(launch_states));
    memcpy(&launch_data_before, &launch_data, sizeof(launch_data_before));
    REQUIRE(lapisid_vmcb_check_launch(&capability, &npt_ledger,
            &npt_test_space, &launch_evidence, launch_pat, layouts, vmcbs, 2,
            (lapisid_lp_group *)0) == invalid);
    REQUIRE(memcmp(&group, &before, sizeof(group)) == 0);
    REQUIRE(memcmp(launch_vmcbs_before, launch_vmcbs, sizeof(launch_vmcbs)) == 0);
    REQUIRE(memcmp(launch_states_before, launch_states, sizeof(launch_states)) == 0);
    REQUIRE(memcmp(&launch_data_before, &launch_data, sizeof(launch_data)) == 0);
    /* Every other NULL argument and every LP count but the group's. */
    for (i = 0; i < 9u; ++i) {
        const lapisid_svm_capability *c = &capability;
        const lapisid_page_ledger *l = &npt_ledger;
        const lapisid_npt_space *s = &npt_test_space;
        const lapisid_svm_launch_evidence *e = &launch_evidence;
        const lapisid_vmcb_control_layout *y = layouts;
        const lapisid_vmcb *const *v = vmcbs;
        uint32_t n = 2;
        REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
        switch (i) {
        case 0: c = (const lapisid_svm_capability *)0; break;
        case 1: l = (const lapisid_page_ledger *)0; break;
        case 2: s = (const lapisid_npt_space *)0; break;
        case 3: e = (const lapisid_svm_launch_evidence *)0; break;
        case 4: y = (const lapisid_vmcb_control_layout *)0; break;
        case 5: v = (const lapisid_vmcb *const *)0; break;
        case 6: n = 0; break;
        case 7: n = 1; break;
        default: n = 3; break;
        }
        REQUIRE(launch_expect_with(c, l, s, e, launch_pat, y, v, n, &group,
                invalid, unknown) == 0);
        REQUIRE(launch_rolls_back(&group, 3u) == 0);
    }
    /* NULL evidence, and each NULL array in it, the memory map with a
     * count of 0 and device cuts with a count of 1 included, and a NULL
     * ACPI snapshot or snapshot array, is refused with the other
     * arguments, before the group: here a VMX group, which step 4 would
     * refuse with AUDIT_REQUIRED. With an SVM group the gate, the snapshot
     * check, the firmware match, the map build or the memory map check
     * would refuse the array with the same status. */
    for (i = 0; i < 12u; ++i) {
        memcpy(&holes, &launch_evidence, sizeof(holes));
        switch (i) {
        case 0: break;
        case 1: holes.profile = (const lapisid_cpuid_reference_profile *)0; break;
        case 2: holes.svm_captures = (const lapisid_svm_lp_capture *)0; break;
        case 3: holes.mtrr_captures = (const lapisid_mtrr_lp_capture *)0; break;
        case 4: holes.processors = (const lapisid_firmware_processor *)0; break;
        case 5:
            holes.madt_processors = (const lapisid_madt_processor *)0;
            break;
        case 6: holes.descriptors = (const lapisid_memory_descriptor *)0; break;
        case 7:
            holes.descriptors = (const lapisid_memory_descriptor *)0;
            holes.descriptor_count = 0;
            break;
        case 8:
            holes.device_cuts = (const lapisid_npt_device_cut *)0;
            holes.device_cut_count = 1;
            break;
        case 9: holes.acpi = (const lapisid_acpi_snapshot *)0; break;
        case 10:
            hole_acpi = launch_data.acpi;
            hole_acpi.rsdp = (const uint8_t *)0;
            holes.acpi = &hole_acpi;
            break;
        default:
            hole_acpi = launch_data.acpi;
            hole_acpi.tables = (const lapisid_acpi_table *)0;
            holes.acpi = &hole_acpi;
            break;
        }
        REQUIRE(launch_group(&group, LAPISID_BACKEND_VMX,
                npt_test_space.root_pa, 3u, layouts) == 0);
        REQUIRE(launch_expect_with(&capability, &npt_ledger, &npt_test_space,
                i == 0 ? (const lapisid_svm_launch_evidence *)0 : &holes,
                launch_pat, layouts, vmcbs, 2, &group, invalid,
                unknown) == 0);
        REQUIRE(launch_rolls_back(&group, 3u) == 0);
    }
    /* Each array NULL with an SVM group: the same refusal. NULL device
     * cuts with a count of 0 are no array, and launch. */
    for (i = 1; i < 12u; ++i) {
        memcpy(&holes, &launch_evidence, sizeof(holes));
        switch (i) {
        case 1: holes.profile = (const lapisid_cpuid_reference_profile *)0; break;
        case 2: holes.svm_captures = (const lapisid_svm_lp_capture *)0; break;
        case 3: holes.mtrr_captures = (const lapisid_mtrr_lp_capture *)0; break;
        case 4: holes.processors = (const lapisid_firmware_processor *)0; break;
        case 5:
            holes.madt_processors = (const lapisid_madt_processor *)0;
            break;
        case 6: holes.descriptors = (const lapisid_memory_descriptor *)0; break;
        case 7:
            holes.descriptors = (const lapisid_memory_descriptor *)0;
            holes.descriptor_count = 0;
            break;
        case 8:
            holes.device_cuts = (const lapisid_npt_device_cut *)0;
            holes.device_cut_count = 1;
            break;
        case 9: holes.acpi = (const lapisid_acpi_snapshot *)0; break;
        case 10:
            hole_acpi = launch_data.acpi;
            hole_acpi.rsdp = (const uint8_t *)0;
            holes.acpi = &hole_acpi;
            break;
        default:
            hole_acpi = launch_data.acpi;
            hole_acpi.tables = (const lapisid_acpi_table *)0;
            holes.acpi = &hole_acpi;
            break;
        }
        REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
        REQUIRE(launch_expect_with(&capability, &npt_ledger, &npt_test_space,
                &holes, launch_pat, layouts, vmcbs, 2, &group, invalid,
                unknown) == 0);
        REQUIRE(launch_rolls_back(&group, 3u) == 0);
    }
    memcpy(&holes, &launch_evidence, sizeof(holes));
    holes.device_cuts = (const lapisid_npt_device_cut *)0;
    REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
    REQUIRE(launch_expect_with(&capability, &npt_ledger, &npt_test_space,
            &holes, launch_pat, layouts, vmcbs, 2, &group, ok, 0) == 0);
    /* The LP count limit: at LAPISID_LP_MAX_COUNT the check goes on and
     * finds LP 2 missing; one more is refused before any LP record. */
    REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
    memset(launch_many_states, 0, sizeof(launch_many_states));
    memcpy(launch_many_states, launch_states, sizeof(launch_states));
    group.states = launch_many_states;
    group.logical_processor_count = LAPISID_LP_MAX_COUNT;
    REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space, layouts,
            vmcbs, LAPISID_LP_MAX_COUNT, &group, absent, 2) == 0);
    REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
    group.states = launch_many_states;
    group.logical_processor_count = LAPISID_LP_MAX_COUNT + 1u;
    REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space, layouts,
            vmcbs, LAPISID_LP_MAX_COUNT + 1u, &group, invalid, unknown) == 0);
    /* A damaged group that counts no LP is refused like a count of 0. */
    REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
    group.logical_processor_count = 0;
    REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space, layouts,
            vmcbs, 0, &group, invalid, unknown) == 0);
    group.logical_processor_count = 2;
    REQUIRE(launch_rolls_back(&group, 3u) == 0);
    /* A capability the gate could not produce, judged before the group:
     * UNSUPPORTED also for a VMX group. */
    bad = capability;
    bad.asid_count = 1;
    REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
    REQUIRE(launch_expect(&bad, &npt_ledger, &npt_test_space, layouts, vmcbs,
            2, &group, unsupported, unknown) == 0);
    REQUIRE(launch_rolls_back(&group, 3u) == 0);
    REQUIRE(launch_group(&group, LAPISID_BACKEND_VMX, npt_test_space.root_pa,
            3u, layouts) == 0);
    REQUIRE(launch_expect(&bad, &npt_ledger, &npt_test_space, layouts, vmcbs,
            2, &group, unsupported, unknown) == 0);
    REQUIRE(launch_rolls_back(&group, 3u) == 0);

    /* The group: VMX, another root, no policy, no states. */
    REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
    REQUIRE(launch_group(&group, LAPISID_BACKEND_VMX, npt_test_space.root_pa,
            3u, layouts) == 0);
    REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space, layouts,
            vmcbs, 2, &group, audit, unknown) == 0);
    REQUIRE(launch_rolls_back(&group, 3u) == 0);
    REQUIRE(launch_group(&group, LAPISID_BACKEND_SVM,
            npt_pool[1].physical_address, 3u, layouts) == 0);
    REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space, layouts,
            vmcbs, 2, &group, audit, unknown) == 0);
    REQUIRE(launch_rolls_back(&group, 3u) == 0);
    REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
    group.immutable_policy = (const void *)0;
    REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space, layouts,
            vmcbs, 2, &group, audit, unknown) == 0);
    REQUIRE(launch_rolls_back(&group, 3u) == 0);
    REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
    group.states = (lapisid_lp_state *)0;
    REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space, layouts,
            vmcbs, 2, &group, audit, unknown) == 0);
    group.states = launch_states;
    REQUIRE(launch_rolls_back(&group, 3u) == 0);
    /* An LP that failed its own step 2 already requested the rollback: the
     * check refuses the group and keeps that first failure; a rolled-back
     * group is refused and stays as it is. */
    REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
    REQUIRE(lapisid_lp_group_fail(&group, 1, unsupported) == ok);
    memcpy(&before, &group, sizeof(before));
    REQUIRE(lapisid_vmcb_check_launch(&capability, &npt_ledger,
            &npt_test_space, &launch_evidence, launch_pat, layouts, vmcbs, 2,
            &group) == audit);
    REQUIRE(memcmp(&group, &before, sizeof(group)) == 0);
    REQUIRE(group.launch_failure == unsupported &&
            group.failed_logical_processor == 1);
    REQUIRE(launch_rolls_back(&group, 3u) == 0);
    memcpy(&before, &group, sizeof(before));
    REQUIRE(lapisid_vmcb_check_launch(&capability, &npt_ledger,
            &npt_test_space, &launch_evidence, launch_pat, layouts, vmcbs, 2,
            &group) == audit);
    REQUIRE(memcmp(&group, &before, sizeof(group)) == 0);

    /* The LP records: an LP that never reported, the first LP in index
     * order; an LP marked active before the rendezvous; each field of a
     * prepared record changed; swapped control pages; the counters. */
    REQUIRE(launch_group(&group, LAPISID_BACKEND_SVM, npt_test_space.root_pa,
            1u, layouts) == 0);
    REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space, layouts,
            vmcbs, 2, &group, absent, 1) == 0);
    REQUIRE(launch_rolls_back(&group, 1u) == 0);
    REQUIRE(launch_group(&group, LAPISID_BACKEND_SVM, npt_test_space.root_pa,
            2u, layouts) == 0);
    REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space, layouts,
            vmcbs, 2, &group, absent, 0) == 0);
    REQUIRE(launch_rolls_back(&group, 2u) == 0);
    REQUIRE(launch_group(&group, LAPISID_BACKEND_SVM, npt_test_space.root_pa,
            0u, layouts) == 0);
    REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space, layouts,
            vmcbs, 2, &group, absent, 0) == 0);
    REQUIRE(launch_rolls_back(&group, 0u) == 0);
    REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
    REQUIRE(lapisid_lp_group_mark_active(&group, 0) == ok);
    REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space, layouts,
            vmcbs, 2, &group, audit, 0) == 0);
    REQUIRE(launch_rolls_back(&group, 3u) == 0);
    for (i = 0; i < 6u; ++i) {
        REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
        switch (i) {
        case 0: launch_states[1].phase = (lapisid_lp_phase)7; break;
        case 1: launch_states[1].logical_processor_index = 0; break;
        case 2: launch_states[1].backend = LAPISID_BACKEND_VMX; break;
        case 3: launch_states[1].immutable_policy = &other_policy; break;
        case 4:
            launch_states[1].translation_root_pa = npt_pool[1].physical_address;
            break;
        default:
            launch_states[1].control_page_pa = UINT64_C(0x08040000);
            break;
        }
        REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space,
                layouts, vmcbs, 2, &group, audit, 1) == 0);
        REQUIRE(launch_rolls_back(&group, 3u) == 0);
    }
    REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
    REQUIRE(launch_group(&group, LAPISID_BACKEND_SVM, npt_test_space.root_pa,
            0u, layouts) == 0);
    REQUIRE(lapisid_lp_group_mark_prepared(&group, 0, layouts[1].vmcb_pa) == ok);
    REQUIRE(lapisid_lp_group_mark_prepared(&group, 1, layouts[0].vmcb_pa) == ok);
    REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space, layouts,
            vmcbs, 2, &group, audit, 0) == 0);
    REQUIRE(launch_rolls_back(&group, 3u) == 0);
    REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
    group.prepared_count = 3;
    REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space, layouts,
            vmcbs, 2, &group, audit, unknown) == 0);
    REQUIRE(launch_rolls_back(&group, 3u) == 0);
    REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
    group.active_count = 1;
    REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space, layouts,
            vmcbs, 2, &group, audit, unknown) == 0);
    REQUIRE(launch_rolls_back(&group, 3u) == 0);

    /* The binding, once for the group: a table entry changed, an unbuilt
     * space, one table page more in the ledger, another effective width,
     * and a ledger that serves more LPs than the group has. */
    REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
    saved = npt_tables[7].entries[0];
    npt_tables[7].entries[0] = saved ^ UINT64_C(0x2);
    REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space, layouts,
            vmcbs, 2, &group, audit, unknown) == 0);
    npt_tables[7].entries[0] = saved;
    REQUIRE(launch_rolls_back(&group, 3u) == 0);
    REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
    copy = npt_test_space;
    copy.built = 0;
    REQUIRE(launch_expect(&capability, &npt_ledger, &copy, layouts, vmcbs, 2,
            &group, invalid, unknown) == 0);
    REQUIRE(launch_rolls_back(&group, 3u) == 0);
    REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
    REQUIRE(lapisid_page_ledger_claim(&npt_ledger, UINT64_C(0x08050000), 1,
            LAPISID_PAGE_TRANSLATION_TABLE, shared) == ok);
    REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space, layouts,
            vmcbs, 2, &group, audit, unknown) == 0);
    REQUIRE(lapisid_page_ledger_release(&npt_ledger, UINT64_C(0x08050000),
            LAPISID_PAGE_TRANSLATION_TABLE, shared) == ok);
    REQUIRE(launch_rolls_back(&group, 3u) == 0);
    REQUIRE(npt_gate_capability(2, 0, LAPISID_SYSCFG_MEM_ENCRYPTION_MODE_EN,
            &sme) == 0);
    REQUIRE(sme.npt_change_tlb_control == 0x03);
    REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
    REQUIRE(launch_expect(&sme, &npt_ledger, &npt_test_space, layouts, vmcbs,
            2, &group, audit, unknown) == 0);
    REQUIRE(launch_rolls_back(&group, 3u) == 0);
    /* A ledger for three LPs: with the two-LP capability the binding
     * refuses it; with a three-LP capability the binding holds, and the
     * group of two is refused because the ledger is not the group's. */
    REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
    moved = npt_ledger;
    moved.logical_processor_count = 3;
    REQUIRE(lapisid_npt_space_check_binding(&npt_test_space, &capability,
            &moved) == audit);
    REQUIRE(launch_expect(&capability, &moved, &npt_test_space, layouts,
            vmcbs, 2, &group, audit, unknown) == 0);
    REQUIRE(launch_rolls_back(&group, 3u) == 0);
    REQUIRE(npt_gate_capability(3, 0, 0, &bad) == 0);
    REQUIRE(lapisid_npt_space_check_binding(&npt_test_space, &bad,
            &moved) == ok);
    REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
    REQUIRE(launch_expect(&bad, &moved, &npt_test_space, layouts, vmcbs, 2,
            &group, audit, unknown) == 0);
    REQUIRE(launch_rolls_back(&group, 3u) == 0);
    /* The lab capability of sixteen LPs against the fixture's ledger and
     * group of two: the binding refuses it, so no LP the gate did not
     * count, and none it counted but left out, is launched. */
    REQUIRE(npt_gate_capability(16, 0, 0, &bad) == 0);
    REQUIRE(lapisid_npt_space_check_binding(&npt_test_space, &bad,
            &npt_ledger) == audit);
    REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
    REQUIRE(launch_expect(&bad, &npt_ledger, &npt_test_space, layouts, vmcbs,
            2, &group, audit, unknown) == 0);
    REQUIRE(launch_rolls_back(&group, 3u) == 0);

    /* The platform evidence, once for the group after the binding and the
     * ledger's LP count (docs/18 section 15). The gate, run again on the
     * captures: LP 1 with EFER.SVME set (another SVM owner), the profile's
     * microcode revision not the captures' (LP 0 the first to differ), and
     * a profile topology of three LPs (v2: none of them one LP's fault).
     * Each refusal is the gate's own status and LP. */
    REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
    launch_data.svm[1].efer |= LAPISID_EFER_SVME;
    REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space, layouts,
            vmcbs, 2, &group, audit, 1) == 0);
    REQUIRE(launch_rolls_back(&group, 3u) == 0);
    launch_evidence_reset();
    REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
    launch_data.profile.model.microcode_revision ^= 1u;
    REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space, layouts,
            vmcbs, 2, &group, unsupported, 0) == 0);
    REQUIRE(launch_rolls_back(&group, 3u) == 0);
    launch_evidence_reset();
    REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
    launch_data.profile.topology.logical_processor_count = 3;
    REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space, layouts,
            vmcbs, 2, &group, audit, unknown) == 0);
    REQUIRE(launch_rolls_back(&group, 3u) == 0);
    launch_evidence_reset();
    /* The capability must be the one the gate gives for those captures, in
     * every field: the legacy capability against the lab captures and the
     * lab capability against the legacy ones (first flush), and one field
     * changed at a time (SVM revision, ASID count, feature ECX, feature EDX
     * without DecodeAssists, guest width 52, which leaves the space's
     * width at 48). Each passes the capability check and the binding, and
     * its own VMCBs pass, so only the comparison refuses it. The LP count
     * cannot differ here, since the binding ties it to the ledger's, and
     * neither can the encryption flag alone, since a usable capability
     * with it set has a C-bit and one without it has none. */
    REQUIRE(launch_setup(&legacy, layouts, vmcbs, &group) == 0);
    REQUIRE(launch_expect(&legacy, &npt_ledger, &npt_test_space, layouts,
            vmcbs, 2, &group, audit, unknown) == 0);
    REQUIRE(launch_rolls_back(&group, 3u) == 0);
    REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
    REQUIRE(launch_expect_legacy(&capability, layouts, vmcbs, &group, audit,
            unknown) == 0);
    REQUIRE(launch_rolls_back(&group, 3u) == 0);
    for (i = 0; i < 5u; ++i) {
        bad = capability;
        switch (i) {
        case 0: bad.svm_revision = 2; break;
        case 1: bad.asid_count = UINT32_C(0x4000); break;
        case 2: bad.svm_feature_ecx = 1; break;
        case 3: bad.svm_feature_edx &= ~UINT32_C(0x80); break;
        default: bad.guest_physical_address_bits = 52; break;
        }
        REQUIRE(lapisid_svm_capability_check(&bad) == ok);
        REQUIRE(lapisid_npt_space_check_binding(&npt_test_space, &bad,
                &npt_ledger) == ok);
        REQUIRE(launch_setup(&bad, layouts, vmcbs, &group) == 0);
        REQUIRE(launch_expect(&bad, &npt_ledger, &npt_test_space, layouts,
                vmcbs, 2, &group, audit, unknown) == 0);
        REQUIRE(launch_rolls_back(&group, 3u) == 0);
    }
    /* With memory encryption on, the gate gives effective width 43 and
     * C-bit 51 while the MTRRs keep 48 bits: the launch holds with a ledger
     * and a space of width 43. A capability that differs from the gate's
     * only in its physical width (47) or its C-bit (50), or only in its
     * effective width (44) with a ledger and a space of that width, is
     * refused. */
    REQUIRE(launch_evidence_fixture(1, 1, &sme, &bad) == 0);
    REQUIRE(sme.memory_encryption_enabled == 1 &&
            sme.effective_physical_address_bits == 43 &&
            sme.c_bit_position == 51);
    REQUIRE(launch_space_build(0, &sme) == 0);
    REQUIRE(launch_setup(&sme, layouts, vmcbs, &group) == 0);
    REQUIRE(launch_expect(&sme, &npt_ledger, &npt_test_space, layouts, vmcbs,
            2, &group, ok, 0) == 0);
    for (i = 0; i < 3u; ++i) {
        bad = sme;
        switch (i) {
        case 0: bad.physical_address_bits = 47; break;
        case 1: bad.c_bit_position = 50; break;
        default: bad.effective_physical_address_bits = 44; break;
        }
        REQUIRE(lapisid_svm_capability_check(&bad) == ok);
        if (i == 2u)
            REQUIRE(launch_space_build(0, &bad) == 0);
        REQUIRE(lapisid_npt_space_check_binding(&npt_test_space, &bad,
                &npt_ledger) == ok);
        REQUIRE(launch_setup(&bad, layouts, vmcbs, &group) == 0);
        REQUIRE(launch_expect(&bad, &npt_ledger, &npt_test_space, layouts,
                vmcbs, 2, &group, audit, unknown) == 0);
        REQUIRE(launch_rolls_back(&group, 3u) == 0);
    }
    REQUIRE(launch_space_fixture(0, 1, &capability, &legacy) == 0);
    REQUIRE(memcmp(&launch_map, &start_map, sizeof(launch_map)) == 0);
    /* The firmware lists (GATE4-01 (a)), with their own status and LP: MP
     * entry 1 disabled (UNSUPPORTED, no LP), one MP entry for two LPs, MP
     * entry 1 with another processor ID (LP 1), LP 1 in a package of its
     * own (LP 1), a third enabled MADT structure for no captured LP, the
     * same structure only Online Capable (UNSUPPORTED), and a MADT that
     * names LP 0 only (LP 1). Each changed MADT list goes into the
     * snapshot's MADT too, so the binding to it passes and the match judges
     * the list (docs/18 section 21). */
    for (i = 0; i < 7u; ++i) {
        REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
        switch (i) {
        case 0: launch_data.mp[1].status_flag = 0; break;
        case 1: launch_evidence.processor_count = 1; break;
        case 2: launch_data.mp[1].processor_id = 7; break;
        case 3: launch_data.mp[1].package = 1; break;
        case 4:
        case 5:
            launch_data.madt[2].type = LAPISID_MADT_TYPE_LOCAL_APIC;
            launch_data.madt[2].apic_id = 2;
            launch_data.madt[2].flags = i == 4u ? LAPISID_MADT_FLAG_ENABLED :
                LAPISID_MADT_FLAG_ONLINE_CAPABLE;
            launch_evidence.madt_processor_count = 3;
            break;
        default: launch_evidence.madt_processor_count = 1; break;
        }
        if (i >= 4u)
            REQUIRE(launch_acpi_madt(0) == 0);
        REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space,
                layouts, vmcbs, 2, &group,
                (i == 0 || i == 5u) ? unsupported : audit,
                (i == 2u || i == 3u || i == 6u) ? 1u : unknown) == 0);
        REQUIRE(launch_rolls_back(&group, 3u) == 0);
        launch_evidence_reset();
    }
    /* The MTRR captures, from which the check builds the map itself: LP 1's
     * MTRRdefType with an MBZ bit, LP 1's frame buffer WB instead of WC,
     * LP 1 in xAPIC mode while LP 0 is in x2APIC mode (each LP 1's fault),
     * a WB range over the local APIC page on both LPs, and the frame buffer
     * UC on both LPs, which builds a map whose UC frame buffer the WC
     * region of the space does not match (neither one LP's fault). */
    for (i = 0; i < 5u; ++i) {
        REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
        switch (i) {
        case 0: launch_data.mtrr[1].mtrr_def_type |= UINT64_C(1) << 12; break;
        case 1: launch_data.mtrr[1].variable_base[3] = UINT64_C(0xd0000006); break;
        case 2: launch_data.mtrr[1].apic_base &= ~LAPISID_APIC_BASE_EXTD; break;
        case 3:
            for (lp = 0; lp < 2u; ++lp) {
                launch_data.mtrr[lp].variable_base[4] = UINT64_C(0xfee00006);
                launch_data.mtrr[lp].variable_mask[4] =
                    UINT64_C(0x0000fffffffff800);
            }
            break;
        default:
            launch_data.mtrr[0].variable_base[3] = UINT64_C(0xd0000000);
            launch_data.mtrr[1].variable_base[3] = UINT64_C(0xd0000000);
            break;
        }
        REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space,
                layouts, vmcbs, 2, &group, audit, i < 3u ? 1u : unknown) == 0);
        REQUIRE(launch_rolls_back(&group, 3u) == 0);
        launch_evidence_reset();
    }
    /* The host PAT: PA0 UC, PA1 of the reserved type 2, no WC field, and
     * the lowest WC field PA2 while the frame buffer's WC region names
     * PA1. A second WC field above PA1 changes nothing. */
    {
        static const uint64_t pats[5] = {
            UINT64_C(0x0007040600070100), UINT64_C(0x0007040600070206),
            UINT64_C(0x0007040600070706), UINT64_C(0x0007040600010706),
            UINT64_C(0x0007040601070106)
        };
        const lapisid_status pat_status[5] = {invalid, invalid, audit, audit,
                                              ok};
        for (i = 0; i < 5u; ++i) {
            REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
            REQUIRE(launch_expect_with(&capability, &npt_ledger,
                    &npt_test_space, &launch_evidence, pats[i], layouts,
                    vmcbs, 2, &group, pat_status[i], unknown) == 0);
            if (pat_status[i] != ok)
                REQUIRE(launch_rolls_back(&group, 3u) == 0);
        }
    }
    /* Region lists that lapisid_npt_space_build accepts and the region
     * check refuses: the low MMIO's WC and UC pieces as one region, the
     * local APIC page mapped, the WC piece at PAT index 0 (host WB), and
     * the UC piece at PAT index 1 (host WC). The first three are refused
     * the same with a count the memory map check refuses (no descriptor,
     * one descriptor too many, one device cut too many): the region check
     * comes first, and nothing reads the arrays at those counts. */
    for (i = 1; i < 5u; ++i) {
        REQUIRE(launch_space_fixture(i, 1, &capability, &legacy) == 0);
        REQUIRE(lapisid_npt_space_check_binding(&npt_test_space, &capability,
                &npt_ledger) == ok);
        REQUIRE(lapisid_npt_regions_check(&capability, &launch_map,
                launch_pat, npt_test_space.regions,
                npt_test_space.region_count) == audit);
        REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
        REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space,
                layouts, vmcbs, 2, &group, audit, unknown) == 0);
        REQUIRE(launch_rolls_back(&group, 3u) == 0);
        if (i == 4u)
            continue;
        if (i == 1u)
            launch_evidence.descriptor_count = 0;
        else if (i == 2u)
            launch_evidence.descriptor_count =
                LAPISID_NPT_SOURCES_MAX_DESCRIPTORS + 1u;
        else
            launch_evidence.device_cut_count =
                LAPISID_NPT_SOURCES_MAX_DEVICE_CUTS + 1u;
        REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
        REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space,
                layouts, vmcbs, 2, &group, audit, unknown) == 0);
        REQUIRE(launch_rolls_back(&group, 3u) == 0);
        launch_evidence_reset();
    }
    /* Region lists that pass the region check and that the memory map does
     * not give (docs/18 section 19), each refused for no LP: a RAM region
     * without execute (region 7), the firmware data below TOP_MEM left out
     * (none holds its first byte, 10 regions below it), the TIS pages
     * mapped (region 12) and the MMIO zone above TOP_MEM2 mapped (region
     * 17). */
    {
        static const uint32_t mismatch[4] = {7, 10, 12, 17};
        for (i = 5; i < 9u; ++i) {
            REQUIRE(launch_space_fixture(i, 1, &capability, &legacy) == 0);
            REQUIRE(lapisid_npt_space_check_binding(&npt_test_space,
                    &capability, &npt_ledger) == ok);
            REQUIRE(lapisid_npt_regions_check(&capability, &launch_map,
                    launch_pat, npt_test_space.regions,
                    npt_test_space.region_count) == ok);
            REQUIRE(launch_sources_are(&capability, audit,
                    LAPISID_NPT_SOURCES_REGIONS_MISMATCH,
                    mismatch[i - 5u]) == 0);
            REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
            REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space,
                    layouts, vmcbs, 2, &group, audit, unknown) == 0);
            REQUIRE(launch_rolls_back(&group, 3u) == 0);
        }
    }
    /* The device cuts reach the check: the space built with the I/O APIC
     * page cut out launches with that cut in the evidence and is refused
     * without it (region 13 holds the page's successor, 12 below it), and
     * the fixture's space is refused with it (region 12 holds the page). */
    REQUIRE(launch_space_fixture(9, 1, &capability, &legacy) == 0);
    launch_data.cuts[0].base = UINT64_C(0xfec00000);
    launch_data.cuts[0].size = UINT64_C(0x1000);
    launch_evidence.device_cut_count = 1;
    REQUIRE(launch_sources_are(&capability, ok, LAPISID_NPT_SOURCES_OK,
            LAPISID_NPT_SOURCES_INDEX_NONE) == 0);
    REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
    REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space, layouts,
            vmcbs, 2, &group, ok, 0) == 0);
    launch_evidence.device_cut_count = 0;
    REQUIRE(launch_sources_are(&capability, audit,
            LAPISID_NPT_SOURCES_REGIONS_MISMATCH, 13) == 0);
    REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
    REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space, layouts,
            vmcbs, 2, &group, audit, unknown) == 0);
    REQUIRE(launch_rolls_back(&group, 3u) == 0);
    REQUIRE(launch_space_fixture(0, 1, &capability, &legacy) == 0);
    launch_data.cuts[0].base = UINT64_C(0xfec00000);
    launch_data.cuts[0].size = UINT64_C(0x1000);
    launch_evidence.device_cut_count = 1;
    REQUIRE(launch_sources_are(&capability, audit,
            LAPISID_NPT_SOURCES_REGIONS_MISMATCH, 12) == 0);
    REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
    REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space, layouts,
            vmcbs, 2, &group, audit, unknown) == 0);
    REQUIRE(launch_rolls_back(&group, 3u) == 0);
    launch_evidence_reset();
    /* The memory map and the device cuts in the evidence, against the
     * fixture's space, each refused for no LP with the classifier's status:
     * a ConventionalMemory descriptor made UnusableMemory (its bytes cut
     * out, region 7), the first two descriptors swapped (descriptor 1
     * overlaps), no descriptor, the last descriptor left out (its bytes
     * undescribed, region 16), ledger range B's descriptor made
     * ConventionalMemory (descriptor 22), a device cut in ledger range A,
     * one over conventional memory (descriptor 3), one of size 0, and one
     * device cut more than the classifier takes. */
    {
        static const lapisid_status map_status[9] = {
            LAPISID_STATUS_AUDIT_REQUIRED, LAPISID_STATUS_INVALID_ARGUMENT,
            LAPISID_STATUS_INVALID_ARGUMENT, LAPISID_STATUS_AUDIT_REQUIRED,
            LAPISID_STATUS_AUDIT_REQUIRED, LAPISID_STATUS_AUDIT_REQUIRED,
            LAPISID_STATUS_AUDIT_REQUIRED, LAPISID_STATUS_INVALID_ARGUMENT,
            LAPISID_STATUS_INVALID_ARGUMENT
        };
        static const lapisid_npt_sources_reason map_reason[9] = {
            LAPISID_NPT_SOURCES_REGIONS_MISMATCH,
            LAPISID_NPT_SOURCES_DESCRIPTOR_OVERLAP,
            LAPISID_NPT_SOURCES_INVALID_ARGUMENT,
            LAPISID_NPT_SOURCES_REGIONS_MISMATCH,
            LAPISID_NPT_SOURCES_RAM_CUT,
            LAPISID_NPT_SOURCES_DEVICE_IN_LEDGER,
            LAPISID_NPT_SOURCES_RAM_CUT,
            LAPISID_NPT_SOURCES_DEVICE_CUT_MALFORMED,
            LAPISID_NPT_SOURCES_INVALID_ARGUMENT
        };
        static const uint32_t map_index[9] = {
            7, 1, LAPISID_NPT_SOURCES_INDEX_NONE, 16, 22, 0, 3, 0,
            LAPISID_NPT_SOURCES_INDEX_NONE
        };
        lapisid_memory_descriptor first;
        for (i = 0; i < 9u; ++i) {
            switch (i) {
            case 0: launch_data.map[7].type = LAPISID_EFI_UNUSABLE_MEMORY; break;
            case 1:
                first = launch_data.map[0];
                launch_data.map[0] = launch_data.map[1];
                launch_data.map[1] = first;
                break;
            case 2: launch_evidence.descriptor_count = 0; break;
            case 3:
                launch_evidence.descriptor_count = LAUNCH_TEST_DESCRIPTORS - 1u;
                break;
            case 4:
                launch_data.map[22].type = LAPISID_EFI_CONVENTIONAL_MEMORY;
                break;
            case 5:
            case 6:
            case 7:
                launch_data.cuts[0].base = i == 5u ? UINT64_C(0x08000000) :
                    i == 6u ? UINT64_C(0x00100000) : UINT64_C(0xfec00000);
                launch_data.cuts[0].size = i == 7u ? 0 : UINT64_C(0x1000);
                launch_evidence.device_cut_count = 1;
                break;
            default:
                for (lp = 0; lp <= LAPISID_NPT_SOURCES_MAX_DEVICE_CUTS; ++lp) {
                    launch_data.cuts[lp].base = UINT64_C(0xfec00000);
                    launch_data.cuts[lp].size = UINT64_C(0x1000);
                }
                launch_evidence.device_cut_count =
                    LAPISID_NPT_SOURCES_MAX_DEVICE_CUTS + 1u;
                break;
            }
            REQUIRE(launch_sources_are(&capability, map_status[i],
                    map_reason[i], map_index[i]) == 0);
            REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
            REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space,
                    layouts, vmcbs, 2, &group, map_status[i], unknown) == 0);
            REQUIRE(launch_rolls_back(&group, 3u) == 0);
            launch_evidence_reset();
        }
    }
    /* The zones, built from the same captures as the map, after it: LP 1's
     * TOP_MEM not LP 0's and LP 0's IORR pair 0 valid (each that LP's
     * fault), TOP_MEM above 4 GBytes on both LPs and SYSCFG without
     * MtrrVarDramEn on both LPs (LP 0, the first to fail). Then zones the
     * build accepts and the memory map does not fit, for no LP: TOP_MEM
     * E0000000h on both LPs leaves the low MMIO's first 256 MBytes
     * undescribed DRAM (region 11), and FF000000h puts the platform MMIO
     * block in the DRAM zone. */
    {
        static const lapisid_memory_zones_reason zones_reason[4] = {
            LAPISID_MEMORY_ZONES_NOT_UNIFORM,
            LAPISID_MEMORY_ZONES_IORR_ENABLED,
            LAPISID_MEMORY_ZONES_TOP_MEM_INVALID,
            LAPISID_MEMORY_ZONES_TOP_MEM_DISABLED
        };
        for (i = 0; i < 6u; ++i) {
            switch (i) {
            case 0: launch_data.mtrr[1].top_mem = UINT64_C(0xc0000000); break;
            case 1:
                launch_data.mtrr[0].iorr_mask[0] |= LAPISID_IORR_MASK_VALID;
                break;
            case 3:
                for (lp = 0; lp < 2u; ++lp)
                    launch_data.svm[lp].syscfg &=
                        ~LAPISID_SYSCFG_MTRR_VAR_DRAM_EN;
                break;
            default:
                for (lp = 0; lp < 2u; ++lp)
                    launch_data.mtrr[lp].top_mem = i == 2u ?
                        UINT64_C(0x100800000) : i == 4u ?
                        UINT64_C(0xe0000000) : UINT64_C(0xff000000);
                break;
            }
            if (i < 4u)
                REQUIRE(launch_zones_refuse(&capability, zones_reason[i],
                        i == 0 ? 1u : 0u) == 0);
            else
                REQUIRE(launch_sources_are(&capability, audit, i == 4u ?
                        LAPISID_NPT_SOURCES_REGIONS_MISMATCH :
                        LAPISID_NPT_SOURCES_PLATFORM_MMIO_IN_DRAM, i == 4u ?
                        11u : LAPISID_NPT_SOURCES_INDEX_NONE) == 0);
            REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
            REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space,
                    layouts, vmcbs, 2, &group, audit,
                    i == 0 ? 1u : i < 4u ? 0u : unknown) == 0);
            REQUIRE(launch_rolls_back(&group, 3u) == 0);
            launch_evidence_reset();
        }
    }
    /* Both LPs in xAPIC mode: UNSUPPORTED, after the region check (a bad
     * host PAT is still INVALID_ARGUMENT) and the memory map check (a
     * descriptor made UnusableMemory is still AUDIT_REQUIRED), and before
     * any LP's VMCB. */
    REQUIRE(launch_space_fixture(0, 0, &capability, &legacy) == 0);
    REQUIRE(launch_map.x2apic_mode == 0);
    REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
    REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space, layouts,
            vmcbs, 2, &group, unsupported, unknown) == 0);
    REQUIRE(launch_rolls_back(&group, 3u) == 0);
    REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
    REQUIRE(launch_expect_with(&capability, &npt_ledger, &npt_test_space,
            &launch_evidence, UINT64_C(0x0007040600070100), layouts, vmcbs, 2,
            &group, invalid, unknown) == 0);
    REQUIRE(launch_rolls_back(&group, 3u) == 0);
    launch_data.map[7].type = LAPISID_EFI_UNUSABLE_MEMORY;
    REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
    REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space, layouts,
            vmcbs, 2, &group, audit, unknown) == 0);
    REQUIRE(launch_rolls_back(&group, 3u) == 0);
    launch_evidence_reset();
    REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
    launch_vmcbs[0].bytes[0x00e] ^= 0x04;
    REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space, layouts,
            vmcbs, 2, &group, unsupported, unknown) == 0);
    REQUIRE(launch_rolls_back(&group, 3u) == 0);
    /* Back to x2APIC mode: the same map as at the start. */
    REQUIRE(launch_space_fixture(0, 1, &capability, &legacy) == 0);
    REQUIRE(memcmp(&launch_map, &start_map, sizeof(launch_map)) == 0);
    /* The order around the evidence, each pair judged as its earlier
     * check: an LP that never reported, the group, the binding and the
     * ledger's LP count before the gate (LP 1 with EFER.SVME set); the gate
     * and the capability's equality before the firmware lists (MP entry 1
     * disabled), and the equality before the MTRR captures (LP 1's
     * MTRRdefType with an MBZ bit); the group and the firmware lists before
     * the MTRR captures; those before the host PAT and before LP 0's
     * changed VMCB. */
    launch_data.svm[1].efer |= LAPISID_EFER_SVME;
    REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
    REQUIRE(launch_group(&group, LAPISID_BACKEND_SVM, npt_test_space.root_pa,
            1u, layouts) == 0);
    REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space, layouts,
            vmcbs, 2, &group, absent, 1) == 0);
    REQUIRE(launch_rolls_back(&group, 1u) == 0);
    REQUIRE(launch_group(&group, LAPISID_BACKEND_VMX, npt_test_space.root_pa,
            3u, layouts) == 0);
    REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space, layouts,
            vmcbs, 2, &group, audit, unknown) == 0);
    REQUIRE(launch_rolls_back(&group, 3u) == 0);
    REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
    REQUIRE(lapisid_page_ledger_claim(&npt_ledger, UINT64_C(0x08050000), 1,
            LAPISID_PAGE_TRANSLATION_TABLE, shared) == ok);
    REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space, layouts,
            vmcbs, 2, &group, audit, unknown) == 0);
    REQUIRE(lapisid_page_ledger_release(&npt_ledger, UINT64_C(0x08050000),
            LAPISID_PAGE_TRANSLATION_TABLE, shared) == ok);
    REQUIRE(launch_rolls_back(&group, 3u) == 0);
    REQUIRE(npt_gate_capability(3, 0, 0, &bad) == 0);
    moved = npt_ledger;
    moved.logical_processor_count = 3;
    REQUIRE(lapisid_npt_space_check_binding(&npt_test_space, &bad,
            &moved) == ok);
    REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
    REQUIRE(launch_expect(&bad, &moved, &npt_test_space, layouts, vmcbs, 2,
            &group, audit, unknown) == 0);
    REQUIRE(launch_rolls_back(&group, 3u) == 0);
    launch_data.mp[1].status_flag = 0;
    REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
    REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space, layouts,
            vmcbs, 2, &group, audit, 1) == 0);
    REQUIRE(launch_rolls_back(&group, 3u) == 0);
    launch_evidence_reset();
    launch_data.mp[1].status_flag = 0;
    REQUIRE(launch_setup(&legacy, layouts, vmcbs, &group) == 0);
    REQUIRE(launch_expect(&legacy, &npt_ledger, &npt_test_space, layouts,
            vmcbs, 2, &group, audit, unknown) == 0);
    REQUIRE(launch_rolls_back(&group, 3u) == 0);
    launch_evidence_reset();
    launch_data.mtrr[1].mtrr_def_type |= UINT64_C(1) << 12;
    REQUIRE(launch_setup(&legacy, layouts, vmcbs, &group) == 0);
    REQUIRE(launch_expect(&legacy, &npt_ledger, &npt_test_space, layouts,
            vmcbs, 2, &group, audit, unknown) == 0);
    REQUIRE(launch_rolls_back(&group, 3u) == 0);
    launch_data.mp[1].status_flag = 0;
    REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
    REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space, layouts,
            vmcbs, 2, &group, unsupported, unknown) == 0);
    REQUIRE(launch_rolls_back(&group, 3u) == 0);
    REQUIRE(launch_group(&group, LAPISID_BACKEND_VMX, npt_test_space.root_pa,
            3u, layouts) == 0);
    REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space, layouts,
            vmcbs, 2, &group, audit, unknown) == 0);
    REQUIRE(launch_rolls_back(&group, 3u) == 0);
    launch_data.mp[1].status_flag = launch_data_good.mp[1].status_flag;
    REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
    REQUIRE(launch_expect_with(&capability, &npt_ledger, &npt_test_space,
            &launch_evidence, UINT64_C(0x0007040600070100), layouts, vmcbs, 2,
            &group, audit, 1) == 0);
    REQUIRE(launch_rolls_back(&group, 3u) == 0);
    REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
    launch_vmcbs[0].bytes[0x00e] ^= 0x04;
    REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space, layouts,
            vmcbs, 2, &group, audit, 1) == 0);
    REQUIRE(launch_rolls_back(&group, 3u) == 0);
    launch_evidence_reset();
    /* The order of the zones and the memory map, each pair judged as its
     * earlier check: the MTRR captures before the zones (LP 1's MTRRdefType
     * with an MBZ bit and LP 0's IORR pair 0 valid: LP 1), the firmware
     * lists before the zones (MP entry 1 disabled: UNSUPPORTED), the zones
     * before the host PAT (LP 0's valid IORR pair and PA0 UC: LP 0) and
     * before the memory map (LP 1's TOP_MEM and the first two descriptors
     * swapped: LP 1), the host PAT before the memory map (PA0 UC and a
     * descriptor made UnusableMemory: INVALID_ARGUMENT), and the memory map
     * before LP 0's changed VMCB (no LP). Then the zones before the counts
     * of the memory map and the device cuts, which the memory map check
     * refuses, not step 2 (LP 1's TOP_MEM with no descriptor, one
     * descriptor too many or one device cut too many: LP 1). Nothing reads
     * the arrays at those counts. */
    for (i = 0; i < 9u; ++i) {
        uint64_t pat = launch_pat;
        lapisid_status status = audit;
        uint32_t failed = unknown;
        lapisid_memory_descriptor first;
        REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
        switch (i) {
        case 0:
            launch_data.mtrr[1].mtrr_def_type |= UINT64_C(1) << 12;
            launch_data.mtrr[0].iorr_mask[0] |= LAPISID_IORR_MASK_VALID;
            failed = 1;
            break;
        case 1:
            launch_data.mp[1].status_flag = 0;
            launch_data.mtrr[0].iorr_mask[0] |= LAPISID_IORR_MASK_VALID;
            status = unsupported;
            break;
        case 2:
            launch_data.mtrr[0].iorr_mask[0] |= LAPISID_IORR_MASK_VALID;
            pat = UINT64_C(0x0007040600070100);
            failed = 0;
            break;
        case 3:
            launch_data.mtrr[1].top_mem = UINT64_C(0xc0000000);
            first = launch_data.map[0];
            launch_data.map[0] = launch_data.map[1];
            launch_data.map[1] = first;
            failed = 1;
            break;
        case 4:
            launch_data.map[7].type = LAPISID_EFI_UNUSABLE_MEMORY;
            pat = UINT64_C(0x0007040600070100);
            status = invalid;
            break;
        case 5:
            launch_data.map[7].type = LAPISID_EFI_UNUSABLE_MEMORY;
            launch_vmcbs[0].bytes[0x00e] ^= 0x04;
            break;
        case 6:
            launch_data.mtrr[1].top_mem = UINT64_C(0xc0000000);
            launch_evidence.descriptor_count = 0;
            failed = 1;
            break;
        case 7:
            launch_data.mtrr[1].top_mem = UINT64_C(0xc0000000);
            launch_evidence.descriptor_count =
                LAPISID_NPT_SOURCES_MAX_DESCRIPTORS + 1u;
            failed = 1;
            break;
        default:
            launch_data.mtrr[1].top_mem = UINT64_C(0xc0000000);
            launch_evidence.device_cut_count =
                LAPISID_NPT_SOURCES_MAX_DEVICE_CUTS + 1u;
            failed = 1;
            break;
        }
        REQUIRE(launch_expect_with(&capability, &npt_ledger, &npt_test_space,
                &launch_evidence, pat, layouts, vmcbs, 2, &group, status,
                failed) == 0);
        REQUIRE(launch_rolls_back(&group, 3u) == 0);
        launch_evidence_reset();
    }

    /* Each LP's VMCB: missing, the same page as a lower LP's, a changed
     * intercept or N_CR3, a layout the control check refuses, N_CR3 of
     * another table in both layout and VMCB, and a TLB_CONTROL other than
     * the first flush. The lowest failing LP is reported. */
    REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
    vmcbs[0] = (const lapisid_vmcb *)0;
    REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space, layouts,
            vmcbs, 2, &group, invalid, 0) == 0);
    REQUIRE(launch_rolls_back(&group, 3u) == 0);
    REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
    vmcbs[1] = (const lapisid_vmcb *)0;
    REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space, layouts,
            vmcbs, 2, &group, invalid, 1) == 0);
    REQUIRE(launch_rolls_back(&group, 3u) == 0);
    REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
    vmcbs[1] = vmcbs[0];
    REQUIRE(lapisid_vmcb_check_control(&capability, &layouts[1], vmcbs[1]) ==
            ok);
    REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space, layouts,
            vmcbs, 2, &group, invalid, 1) == 0);
    REQUIRE(launch_rolls_back(&group, 3u) == 0);
    REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
    launch_vmcbs[1].bytes[0x00e] ^= 0x04; /* the CPUID intercept, bit 18 */
    REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space, layouts,
            vmcbs, 2, &group, audit, 1) == 0);
    REQUIRE(launch_rolls_back(&group, 3u) == 0);
    REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
    /* IOIO_PROT (bit 27) clear on the last LP: its ports would pass
     * through unaudited, the option the owner refused (docs/18 section
     * 8.8), so launch refuses and rolls every LP back. */
    launch_vmcbs[1].bytes[0x00f] ^= 0x08;
    REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space, layouts,
            vmcbs, 2, &group, audit, 1) == 0);
    REQUIRE(launch_rolls_back(&group, 3u) == 0);
    REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
    launch_vmcbs[1].bytes[0x0b1] ^= 0x10; /* N_CR3 now table 1 */
    REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space, layouts,
            vmcbs, 2, &group, audit, 1) == 0);
    REQUIRE(launch_rolls_back(&group, 3u) == 0);
    REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
    layouts[1].guest_asid = 0;
    REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space, layouts,
            vmcbs, 2, &group, invalid, 1) == 0);
    REQUIRE(launch_rolls_back(&group, 3u) == 0);
    REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
    layouts[1].nested_cr3_pa = npt_pool[1].physical_address;
    REQUIRE(launch_vmcb_ready(&capability, layouts, 1) == 0);
    REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space, layouts,
            vmcbs, 2, &group, audit, 1) == 0);
    REQUIRE(launch_rolls_back(&group, 3u) == 0);
    for (i = 0; i < 3u; ++i) {
        REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
        launch_vmcbs[1].bytes[0x05c] = wrong_flush[i];
        REQUIRE(lapisid_vmcb_check_control(&capability, &layouts[1],
                vmcbs[1]) == ok);
        REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space,
                layouts, vmcbs, 2, &group, audit, 1) == 0);
        REQUIRE(launch_rolls_back(&group, 3u) == 0);
    }
    REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
    launch_vmcbs[0].bytes[0x05c] = 0x00;
    launch_vmcbs[1].bytes[0x05c] = 0x00;
    REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space, layouts,
            vmcbs, 2, &group, audit, 0) == 0);
    REQUIRE(launch_rolls_back(&group, 3u) == 0);
    /* A pending injection: #GP(0) on LP 1 with CR0.PE set, #DB on LP 0 and
     * the real-mode #GP(0) on LP 1 with CR0.PE clear. Each passes
     * lapisid_vmcb_check_control but not the first VMRUN, before which no
     * guest instruction has run. */
    for (i = 0; i < 3u; ++i) {
        const uint32_t lp = i == 1u ? 0u : 1u;
        REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
        vmcb_store(launch_vmcbs[lp].bytes, 0x558,
                   i == 0 ? UINT64_C(0x0000000080000011) : 0, 8);
        vmcb_store(launch_vmcbs[lp].bytes, 0x0a8,
                   i == 0 ? UINT64_C(0x0000000080000b0d) :
                   i == 1u ? UINT64_C(0x0000000080000301) :
                             UINT64_C(0x000000008000030d), 8);
        REQUIRE(lapisid_vmcb_check_control(&capability, &layouts[lp],
                vmcbs[lp]) == ok);
        REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space,
                layouts, vmcbs, 2, &group, audit, lp) == 0);
        REQUIRE(launch_rolls_back(&group, 3u) == 0);
    }

    /* The claims: LP 1's MSRPM on a free page, its IOPM not at the claim's
     * start, its VMCB on a free page, and the two VMCBs swapped between the
     * LPs, each consistently in layout, VMCB and LP record. */
    REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
    layouts[1].msrpm_pa = UINT64_C(0x08040000);
    REQUIRE(launch_vmcb_ready(&capability, layouts, 1) == 0);
    REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space, layouts,
            vmcbs, 2, &group, audit, 1) == 0);
    REQUIRE(launch_rolls_back(&group, 3u) == 0);
    REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
    layouts[1].iopm_pa = UINT64_C(0x08033000);
    REQUIRE(launch_vmcb_ready(&capability, layouts, 1) == 0);
    REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space, layouts,
            vmcbs, 2, &group, audit, 1) == 0);
    REQUIRE(launch_rolls_back(&group, 3u) == 0);
    REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
    layouts[1].vmcb_pa = UINT64_C(0x08040000);
    REQUIRE(launch_vmcb_ready(&capability, layouts, 1) == 0);
    REQUIRE(launch_group(&group, LAPISID_BACKEND_SVM, npt_test_space.root_pa,
            3u, layouts) == 0);
    REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space, layouts,
            vmcbs, 2, &group, audit, 1) == 0);
    REQUIRE(launch_rolls_back(&group, 3u) == 0);
    REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
    layouts[0].vmcb_pa = UINT64_C(0x08021000);
    layouts[1].vmcb_pa = UINT64_C(0x08020000);
    REQUIRE(launch_group(&group, LAPISID_BACKEND_SVM, npt_test_space.root_pa,
            3u, layouts) == 0);
    REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space, layouts,
            vmcbs, 2, &group, audit, 0) == 0);
    REQUIRE(launch_rolls_back(&group, 3u) == 0);

    /* After all of that the unchanged setup still launches. */
    REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
    REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space, layouts,
            vmcbs, 2, &group, ok, 0) == 0);
    return 0;
}

/* The ACPI snapshot in the launch decision (vmcb.h steps 2, 8 and 10;
 * docs/18 section 21), on the launch fixture, whose snapshot names
 * "FACP", the MADT of the evidence's MADT list and "HPET". Each refusal
 * here judges the platform, so it is recorded for no LP unless an earlier
 * check names one, and it rolls every LP back; the snapshot is only read
 * (launch_expect_with). */
static int test_vmcb_check_launch_acpi(void)
{
    static const char devices[8][5] = {
        "TPM2", "TCPA", "IVRS", "DMAR", "IORT", "RIMT", "IOVT", "VIOT"
    };
    static uint64_t entries[ACPI_TEST_ENTRIES];
    const lapisid_status ok = LAPISID_STATUS_OK;
    const lapisid_status invalid = LAPISID_STATUS_INVALID_ARGUMENT;
    const lapisid_status audit = LAPISID_STATUS_AUDIT_REQUIRED;
    const lapisid_status unsupported = LAPISID_STATUS_UNSUPPORTED;
    const uint32_t unknown = LAPISID_LP_INDEX_UNKNOWN;
    const uint32_t none = LAPISID_ACPI_INDEX_NONE;
    lapisid_svm_capability capability;
    lapisid_svm_capability legacy;
    lapisid_svm_capability bad;
    lapisid_vmcb_control_layout layouts[2];
    const lapisid_vmcb *vmcbs[2];
    lapisid_lp_group group;
    lapisid_acpi_inventory inventory;
    lapisid_acpi_table swapped;
    uint8_t *madt_bytes;
    uint32_t i;
    uint32_t k;

    /* The fixture's snapshot passes on its own, the MADT as table 2 and no
     * TPM interface table or IOMMU description in it, and its MADT holds
     * the evidence's two MADT processors: the launch holds. What no check
     * here can see is a snapshot that agrees with itself and with the
     * evidence's lists but is not the firmware's; binding it to the
     * platform record comes with a later slice. That slice also brings
     * rule (g) (docs/18 section 16.3: EXTD = 1 without an IVRS gives
     * AUDIT_REQUIRED until a native validation of exactly that
     * configuration is recorded), and then this case, x2APIC on both LPs
     * with no IOMMU description and no such record, must become
     * AUDIT_REQUIRED (docs/18 section 21.4, J12). */
    REQUIRE(launch_space_fixture(0, 1, &capability, &legacy) == 0);
    REQUIRE(lapisid_acpi_snapshot_check(&launch_data.acpi, &inventory,
            (lapisid_acpi_report *)0) == ok);
    REQUIRE(inventory.madt == LAUNCH_ACPI_MADT && inventory.tpm == none &&
            inventory.iommu == none);
    REQUIRE(lapisid_madt_check(launch_data.tables[LAUNCH_ACPI_MADT].bytes,
            launch_data.tables[LAUNCH_ACPI_MADT].length, launch_data.madt, 2,
            (lapisid_madt_report *)0) == ok);
    REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
    REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space, layouts,
            vmcbs, 2, &group, ok, 0) == 0);

    /* The snapshot, refused with the snapshot check's own status: the
     * XSDT's checksum broken, an ACPI 1.0 RSDP (Revision 0, both checksums
     * right), an XSDT of 257 entries (three that name the tables, the rest
     * 0), one table record more than the XSDT names, the MADT renamed
     * "APIX" (its checksum right) and no table record. */
    for (i = 0; i < 6u; ++i) {
        lapisid_status status = audit;
        REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
        switch (i) {
        case 0:
            launch_data.xsdt[40] = (uint8_t)(launch_data.xsdt[40] ^ 1u);
            break;
        case 1:
            launch_data.rsdp[15] = 0;
            acpi_rsdp_seal(launch_data.rsdp);
            status = unsupported;
            break;
        case 2:
            memset(entries, 0, sizeof(entries));
            for (k = 0; k < 3u; ++k)
                entries[k] = acpi_test_pa(k + 1u);
            acpi_xsdt_build(launch_data.xsdt, entries, ACPI_TEST_ENTRIES);
            launch_data.tables[0].length = 36u + 8u * ACPI_TEST_ENTRIES;
            status = unsupported;
            break;
        case 3:
            acpi_header(launch_data.acpi_bytes[3], "SSDT", 48);
            launch_data.tables[4].physical_address = acpi_test_pa(4);
            launch_data.tables[4].length = 48;
            launch_data.acpi.table_count = LAUNCH_ACPI_TABLES;
            break;
        case 4:
            madt_bytes = launch_data.acpi_bytes[LAUNCH_ACPI_MADT - 1u];
            madt_bytes[3] = 0x58;
            acpi_sum_to_zero(madt_bytes,
                             launch_data.tables[LAUNCH_ACPI_MADT].length, 9);
            break;
        default:
            launch_data.acpi.table_count = 0;
            status = invalid;
            break;
        }
        REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space,
                layouts, vmcbs, 2, &group, status, unknown) == 0);
        REQUIRE(launch_rolls_back(&group, 3u) == 0);
        launch_evidence_reset();
    }
    /* The snapshot's counts are the snapshot check's to judge, not step
     * 2's: with no table record and a VMX group, step 4 refuses first. */
    launch_data.acpi.table_count = 0;
    REQUIRE(launch_group(&group, LAPISID_BACKEND_VMX, npt_test_space.root_pa,
            3u, layouts) == 0);
    REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space, layouts,
            vmcbs, 2, &group, audit, unknown) == 0);
    REQUIRE(launch_rolls_back(&group, 3u) == 0);
    launch_evidence_reset();

    /* The evidence's MADT list bound to the snapshot's MADT, with
     * lapisid_madt_check's own status: LP 1's structure of type 9 (Local
     * x2APIC) in the list where the MADT has type 0; the list unchanged
     * and a structure for an absent processor (ID 5, flags 0) after the
     * two in the MADT. The firmware match alone would pass either (both
     * AUDIT_REQUIRED). Then a Multiprocessor Wakeup structure after the
     * processors (UNSUPPORTED); and a list count above
     * LAPISID_MADT_PROCESSOR_MAX (INVALID_ARGUMENT, before the list is
     * read). */
    for (i = 0; i < 4u; ++i) {
        lapisid_status status = audit;
        REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
        switch (i) {
        case 0:
            launch_data.madt[1].type = LAPISID_MADT_TYPE_LOCAL_X2APIC;
            break;
        case 1:
            launch_data.madt[2].type = LAPISID_MADT_TYPE_LOCAL_APIC;
            launch_data.madt[2].apic_id = 5;
            launch_data.madt[2].flags = 0;
            launch_evidence.madt_processor_count = 3;
            REQUIRE(launch_acpi_madt(0) == 0);
            launch_evidence.madt_processor_count = 2;
            break;
        case 2:
            REQUIRE(launch_acpi_madt(1) == 0);
            status = unsupported;
            break;
        default:
            launch_evidence.madt_processor_count =
                LAPISID_MADT_PROCESSOR_MAX + 1u;
            status = invalid;
            break;
        }
        REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space,
                layouts, vmcbs, 2, &group, status, unknown) == 0);
        REQUIRE(launch_rolls_back(&group, 3u) == 0);
        launch_evidence_reset();
    }
    /* The MADT the binding reads is the one the snapshot check found:
     * named first, with "FACP" second, it binds and launches. */
    REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
    swapped = launch_data.tables[1];
    launch_data.tables[1] = launch_data.tables[2];
    launch_data.tables[2] = swapped;
    for (k = 0; k < 3u; ++k)
        entries[k] = launch_data.tables[k + 1u].physical_address;
    acpi_xsdt_build(launch_data.xsdt, entries, 3);
    REQUIRE(lapisid_acpi_snapshot_check(&launch_data.acpi, &inventory,
            (lapisid_acpi_report *)0) == ok && inventory.madt == 1u);
    REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space, layouts,
            vmcbs, 2, &group, ok, 0) == 0);
    launch_evidence_reset();

    /* A TPM interface table or an IOMMU description named last in the
     * XSDT: UNSUPPORTED for no LP (owner decision E4, docs/18 R13). An
     * "SSDT" there launches. */
    for (i = 0; i < 9u; ++i) {
        REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
        launch_acpi_add(i < 8u ? devices[i] : "SSDT");
        REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space,
                layouts, vmcbs, 2, &group, i < 8u ? unsupported : ok,
                i < 8u ? unknown : 0u) == 0);
        if (i < 8u)
            REQUIRE(launch_rolls_back(&group, 3u) == 0);
        launch_evidence_reset();
    }

    /* The order, each pair judged as its earlier check: the gate before
     * the snapshot (LP 1 with EFER.SVME set and the XSDT's checksum broken:
     * LP 1); the snapshot before the firmware lists (the XSDT's checksum
     * broken and MP entry 1 with another processor ID: no LP); the snapshot
     * before the binding (an ACPI 1.0 RSDP and LP 1's flags changed in the
     * list: UNSUPPORTED); the binding before the firmware lists (those
     * flags and MP entry 1's ID: no LP); the zones before a TPM interface
     * table (LP 1's TOP_MEM and "TPM2": LP 1); and a TPM interface table
     * before the VMCBs ("TPM2" and LP 0's TLB_CONTROL 00h: UNSUPPORTED for
     * no LP). */
    for (i = 0; i < 6u; ++i) {
        lapisid_status status = audit;
        uint32_t failed = unknown;
        REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
        switch (i) {
        case 0:
            launch_data.svm[1].efer |= LAPISID_EFER_SVME;
            launch_data.xsdt[40] = (uint8_t)(launch_data.xsdt[40] ^ 1u);
            failed = 1;
            break;
        case 1:
            launch_data.xsdt[40] = (uint8_t)(launch_data.xsdt[40] ^ 1u);
            launch_data.mp[1].processor_id = 7;
            break;
        case 2:
            launch_data.rsdp[15] = 0;
            acpi_rsdp_seal(launch_data.rsdp);
            launch_data.madt[1].flags |= UINT32_C(0x80000000);
            status = unsupported;
            break;
        case 3:
            launch_data.madt[1].flags |= UINT32_C(0x80000000);
            launch_data.mp[1].processor_id = 7;
            break;
        case 4:
            launch_data.mtrr[1].top_mem = UINT64_C(0xc0000000);
            launch_acpi_add("TPM2");
            failed = 1;
            break;
        default:
            launch_acpi_add("TPM2");
            launch_vmcbs[0].bytes[0x05c] = 0x00;
            status = unsupported;
            break;
        }
        REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space,
                layouts, vmcbs, 2, &group, status, failed) == 0);
        REQUIRE(launch_rolls_back(&group, 3u) == 0);
        launch_evidence_reset();
    }
    /* The capability before the snapshot: a capability that differs from
     * the gate's in its SVM revision only, with an ACPI 1.0 RSDP, is
     * refused as the capability (AUDIT_REQUIRED for no LP), not as the
     * RSDP (UNSUPPORTED). */
    bad = capability;
    bad.svm_revision = capability.svm_revision ^ 1u;
    REQUIRE(lapisid_svm_capability_check(&bad) == ok);
    REQUIRE(launch_setup(&bad, layouts, vmcbs, &group) == 0);
    launch_data.rsdp[15] = 0;
    acpi_rsdp_seal(launch_data.rsdp);
    REQUIRE(launch_expect(&bad, &npt_ledger, &npt_test_space, layouts,
            vmcbs, 2, &group, audit, unknown) == 0);
    REQUIRE(launch_rolls_back(&group, 3u) == 0);
    launch_evidence_reset();
    /* The region and memory map checks before a TPM interface table: each
     * space the region check (variants 1 to 4) or the memory map check (5
     * to 8) refuses is refused the same with "TPM2" named. */
    for (i = 1; i < 9u; ++i) {
        REQUIRE(launch_space_fixture(i, 1, &capability, &legacy) == 0);
        REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
        launch_acpi_add("TPM2");
        REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space,
                layouts, vmcbs, 2, &group, audit, unknown) == 0);
        REQUIRE(launch_rolls_back(&group, 3u) == 0);
    }
    /* Both LPs in xAPIC mode with "TPM2": UNSUPPORTED for no LP either way,
     * so the order of those two refusals cannot be seen. */
    REQUIRE(launch_space_fixture(0, 0, &capability, &legacy) == 0);
    REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
    launch_acpi_add("TPM2");
    REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space, layouts,
            vmcbs, 2, &group, unsupported, unknown) == 0);
    REQUIRE(launch_rolls_back(&group, 3u) == 0);

    /* Back to the fixture: the unchanged setup launches. */
    REQUIRE(launch_space_fixture(0, 1, &capability, &legacy) == 0);
    REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
    REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space, layouts,
            vmcbs, 2, &group, ok, 0) == 0);
    return 0;
}

/* MTRR memory-type map and NPT region list (docs/18 section 13). The MTRR
 * values are synthetic, in the shape AMD firmware programs, not a capture:
 * WB conventional memory, UC legacy video, WP and UC option ROM space and a
 * WP BIOS in the fixed ranges; WB variable ranges over the low 3.25 GBytes,
 * a WC frame buffer above them and UC as the default type; TOP_MEM2 at 17
 * GBytes with Tom2ForceMemTypeWB. */
#define MTRR_TEST_SYSCFG UINT64_C(0x00740000) /* MtrrFixDramEn, MtrrVarDramEn, MtrrTom2En, Tom2ForceMemTypeWB */
#define MTRR_TEST_APIC UINT64_C(0xfee00000)
#define MTRR_TEST_LIMIT (UINT64_C(1) << 48)
#define MTRR_TEST_RUNS 10u
#define MTRR_TEST_SOURCES 8u
#define MTRR_TEST_REGIONS 11u
#define MTRR_TEST_TABLES 23u
#define MTRR_UC LAPISID_MEMORY_TYPE_UC
#define MTRR_WC LAPISID_MEMORY_TYPE_WC
#define MTRR_WT LAPISID_MEMORY_TYPE_WT
#define MTRR_WP LAPISID_MEMORY_TYPE_WP
#define MTRR_WB LAPISID_MEMORY_TYPE_WB
#define MTRR_PAIRS(runs) ((uint32_t)(sizeof(runs) / sizeof((runs)[0]) / 2u))

/* Expected runs as (start, type) pairs: the fixture's. */
static const uint64_t mtrr_runs_fixture[] = {
    UINT64_C(0x000000000), MTRR_WB, UINT64_C(0x0000a0000), MTRR_UC,
    UINT64_C(0x0000c0000), MTRR_WP, UINT64_C(0x0000cc000), MTRR_UC,
    UINT64_C(0x0000f0000), MTRR_WP, UINT64_C(0x000100000), MTRR_WB,
    UINT64_C(0x0d0000000), MTRR_WC, UINT64_C(0x0d8000000), MTRR_UC,
    UINT64_C(0x100000000), MTRR_WB, UINT64_C(0x440000000), MTRR_UC
};
/* MTRRdefType.E clear. */
static const uint64_t mtrr_runs_disabled[] = {UINT64_C(0), MTRR_UC};
/* No fixed ranges in effect: variable range 0 is WB from 0. */
static const uint64_t mtrr_runs_no_fixed[] = {
    UINT64_C(0x000000000), MTRR_WB, UINT64_C(0x0d0000000), MTRR_WC,
    UINT64_C(0x0d8000000), MTRR_UC, UINT64_C(0x100000000), MTRR_WB,
    UINT64_C(0x440000000), MTRR_UC
};
/* No WB above 4 GBytes through TOP_MEM2. */
static const uint64_t mtrr_runs_no_tom2[] = {
    UINT64_C(0x000000000), MTRR_WB, UINT64_C(0x0000a0000), MTRR_UC,
    UINT64_C(0x0000c0000), MTRR_WP, UINT64_C(0x0000cc000), MTRR_UC,
    UINT64_C(0x0000f0000), MTRR_WP, UINT64_C(0x000100000), MTRR_WB,
    UINT64_C(0x0d0000000), MTRR_WC, UINT64_C(0x0d8000000), MTRR_UC
};
/* TOP_MEM2 at or above 2^48: WB from 4 GBytes to the end. */
static const uint64_t mtrr_runs_tom2_end[] = {
    UINT64_C(0x000000000), MTRR_WB, UINT64_C(0x0000a0000), MTRR_UC,
    UINT64_C(0x0000c0000), MTRR_WP, UINT64_C(0x0000cc000), MTRR_UC,
    UINT64_C(0x0000f0000), MTRR_WP, UINT64_C(0x000100000), MTRR_WB,
    UINT64_C(0x0d0000000), MTRR_WC, UINT64_C(0x0d8000000), MTRR_UC,
    UINT64_C(0x100000000), MTRR_WB
};
/* TOP_MEM2 one 8-MByte unit above 4 GBytes. */
static const uint64_t mtrr_runs_tom2_unit[] = {
    UINT64_C(0x000000000), MTRR_WB, UINT64_C(0x0000a0000), MTRR_UC,
    UINT64_C(0x0000c0000), MTRR_WP, UINT64_C(0x0000cc000), MTRR_UC,
    UINT64_C(0x0000f0000), MTRR_WP, UINT64_C(0x000100000), MTRR_WB,
    UINT64_C(0x0d0000000), MTRR_WC, UINT64_C(0x0d8000000), MTRR_UC,
    UINT64_C(0x100000000), MTRR_WB, UINT64_C(0x100800000), MTRR_UC
};
/* A WT range over the first 2 GBytes: WT with only WB gives WT. */
static const uint64_t mtrr_runs_wt[] = {
    UINT64_C(0x000000000), MTRR_WB, UINT64_C(0x0000a0000), MTRR_UC,
    UINT64_C(0x0000c0000), MTRR_WP, UINT64_C(0x0000cc000), MTRR_UC,
    UINT64_C(0x0000f0000), MTRR_WP, UINT64_C(0x000100000), MTRR_WT,
    UINT64_C(0x080000000), MTRR_WB, UINT64_C(0x0d0000000), MTRR_WC,
    UINT64_C(0x0d8000000), MTRR_UC, UINT64_C(0x100000000), MTRR_WB,
    UINT64_C(0x440000000), MTRR_UC
};
/* A UC range over C0000000h..CFFFFFFFh: UC with WB (and WT) gives UC. */
static const uint64_t mtrr_runs_uc[] = {
    UINT64_C(0x000000000), MTRR_WB, UINT64_C(0x0000a0000), MTRR_UC,
    UINT64_C(0x0000c0000), MTRR_WP, UINT64_C(0x0000cc000), MTRR_UC,
    UINT64_C(0x0000f0000), MTRR_WP, UINT64_C(0x000100000), MTRR_WB,
    UINT64_C(0x0c0000000), MTRR_UC, UINT64_C(0x0d0000000), MTRR_WC,
    UINT64_C(0x0d8000000), MTRR_UC, UINT64_C(0x100000000), MTRR_WB,
    UINT64_C(0x440000000), MTRR_UC
};
/* A UC 4-KByte range at C0000000h inside WB memory, for the APIC page. */
static const uint64_t mtrr_runs_apic_range[] = {
    UINT64_C(0x000000000), MTRR_WB, UINT64_C(0x0000a0000), MTRR_UC,
    UINT64_C(0x0000c0000), MTRR_WP, UINT64_C(0x0000cc000), MTRR_UC,
    UINT64_C(0x0000f0000), MTRR_WP, UINT64_C(0x000100000), MTRR_WB,
    UINT64_C(0x0c0000000), MTRR_UC, UINT64_C(0x0c0001000), MTRR_WB,
    UINT64_C(0x0d0000000), MTRR_WC, UINT64_C(0x0d8000000), MTRR_UC,
    UINT64_C(0x100000000), MTRR_WB, UINT64_C(0x440000000), MTRR_UC
};
/* A UC 4-KByte range at 4 GBytes: a variable range overrides the default
 * WB below TOP_MEM2, and the UC run from D8000000h goes on through it. */
static const uint64_t mtrr_runs_tom2_hole[] = {
    UINT64_C(0x000000000), MTRR_WB, UINT64_C(0x0000a0000), MTRR_UC,
    UINT64_C(0x0000c0000), MTRR_WP, UINT64_C(0x0000cc000), MTRR_UC,
    UINT64_C(0x0000f0000), MTRR_WP, UINT64_C(0x000100000), MTRR_WB,
    UINT64_C(0x0d0000000), MTRR_WC, UINT64_C(0x0d8000000), MTRR_UC,
    UINT64_C(0x100001000), MTRR_WB, UINT64_C(0x440000000), MTRR_UC
};

/* What the guest may reach in the fixture: conventional memory below the
 * EBDA, option ROMs and BIOS, RAM to 3.125 GBytes in two adjacent ranges,
 * the frame buffer, the I/O APIC and local APIC area, RAM from 4 to 17
 * GBytes and an MMIO range above it. */
static const lapisid_npt_source_range mtrr_source_list[MTRR_TEST_SOURCES] = {
    {UINT64_C(0x000000000), UINT64_C(0x00009f000), 7, 1, {0, 0, 0, 0, 0, 0}},
    {UINT64_C(0x0000c0000), UINT64_C(0x000040000), 5, 0, {0, 0, 0, 0, 0, 0}},
    {UINT64_C(0x000100000), UINT64_C(0x0bff00000), 7, 1, {0, 0, 0, 0, 0, 0}},
    {UINT64_C(0x0c0000000), UINT64_C(0x008000000), 7, 1, {0, 0, 0, 0, 0, 0}},
    {UINT64_C(0x0d0000000), UINT64_C(0x010000000), 3, 0, {0, 0, 0, 0, 0, 0}},
    {UINT64_C(0x0fec00000), UINT64_C(0x000400000), 3, 0, {0, 0, 0, 0, 0, 0}},
    {UINT64_C(0x100000000), UINT64_C(0x340000000), 7, 1, {0, 0, 0, 0, 0, 0}},
    {UINT64_C(0x440000000), UINT64_C(0x010000000), 3, 0, {0, 0, 0, 0, 0, 0}}
};

/* The regions with the example host PAT (PA0 WB, PA1 WC): the option ROM
 * and BIOS range cut at its WP/UC/WP runs, the two RAM ranges joined, the
 * frame buffer cut at its WC/UC runs with PAT index 1 for WC, and the local
 * APIC page cut out. */
static const lapisid_npt_region mtrr_expected_regions[MTRR_TEST_REGIONS] = {
    {UINT64_C(0x000000000), UINT64_C(0x00009f000), 7, 0, 1, {0, 0, 0, 0, 0}},
    {UINT64_C(0x0000c0000), UINT64_C(0x00000c000), 5, 0, 0, {0, 0, 0, 0, 0}},
    {UINT64_C(0x0000cc000), UINT64_C(0x000024000), 5, 0, 0, {0, 0, 0, 0, 0}},
    {UINT64_C(0x0000f0000), UINT64_C(0x000010000), 5, 0, 0, {0, 0, 0, 0, 0}},
    {UINT64_C(0x000100000), UINT64_C(0x0c7f00000), 7, 0, 1, {0, 0, 0, 0, 0}},
    {UINT64_C(0x0d0000000), UINT64_C(0x008000000), 3, 1, 0, {0, 0, 0, 0, 0}},
    {UINT64_C(0x0d8000000), UINT64_C(0x008000000), 3, 0, 0, {0, 0, 0, 0, 0}},
    {UINT64_C(0x0fec00000), UINT64_C(0x000200000), 3, 0, 0, {0, 0, 0, 0, 0}},
    {UINT64_C(0x0fee01000), UINT64_C(0x0001ff000), 3, 0, 0, {0, 0, 0, 0, 0}},
    {UINT64_C(0x100000000), UINT64_C(0x340000000), 7, 0, 1, {0, 0, 0, 0, 0}},
    {UINT64_C(0x440000000), UINT64_C(0x010000000), 3, 0, 0, {0, 0, 0, 0, 0}}
};

static lapisid_mtrr_lp_capture mtrr_captures[2];
static lapisid_mtrr_lp_capture mtrr_captures_before[2];
static lapisid_mtrr_map mtrr_test_map;
static lapisid_mtrr_map mtrr_tamper;
static lapisid_npt_source_range mtrr_sources[LAPISID_NPT_MAX_REGIONS + 1u];
static lapisid_npt_region mtrr_check_regions[16];

/* One storage, so that an output can be placed over an input. */
static union {
    lapisid_mtrr_map map;
    lapisid_svm_capability capability;
    lapisid_svm_lp_capture svm[2];
    lapisid_mtrr_lp_capture mtrr[2];
    lapisid_npt_region regions[16];
    lapisid_npt_source_range sources[16];
    lapisid_mtrr_map_report report;
    uint32_t count;
} mtrr_alias;

/* One LP's MTRRs and APIC_BASE as the fixture has them. */
static void mtrr_test_lp(lapisid_mtrr_lp_capture *capture, uint64_t apic_base)
{
    memset(capture, 0, sizeof(*capture));
    capture->mtrr_cap = UINT64_C(0x508);              /* VCNT 8, FIX, WC */
    capture->mtrr_def_type = UINT64_C(0xc00);         /* E, FE, default UC */
    capture->fixed[0] = UINT64_C(0x0606060606060606);  /* 00000h: WB */
    capture->fixed[1] = UINT64_C(0x0606060606060606);  /* 80000h: WB */
    capture->fixed[3] = UINT64_C(0x0505050505050505);  /* C0000h: WP */
    capture->fixed[4] = UINT64_C(0x0000000005050505);  /* C8000h: WP; CC000h: UC */
    capture->fixed[9] = UINT64_C(0x0505050505050505);  /* F0000h: WP */
    capture->fixed[10] = UINT64_C(0x0505050505050505); /* F8000h: WP */
    capture->variable_base[0] = UINT64_C(0x0000000000000006);
    capture->variable_mask[0] = UINT64_C(0x0000ffff80000800); /* 2 GBytes WB at 0 */
    capture->variable_base[1] = UINT64_C(0x0000000080000006);
    capture->variable_mask[1] = UINT64_C(0x0000ffffc0000800); /* 1 GByte WB */
    capture->variable_base[2] = UINT64_C(0x00000000c0000006);
    capture->variable_mask[2] = UINT64_C(0x0000fffff0000800); /* 256 MBytes WB */
    capture->variable_base[3] = UINT64_C(0x00000000d0000001);
    capture->variable_mask[3] = UINT64_C(0x0000fffff8000800); /* 128 MBytes WC */
    capture->top_mem2 = UINT64_C(0x0000000440000000);         /* 17 GBytes */
    capture->apic_base = apic_base;
    capture->top_mem = UINT64_C(0x00000000d0000000);          /* 3.25 GBytes */
}

/* LP 0 the BSP (APIC_BASE.BSC set), LP 1 an AP, both in xAPIC mode. */
static void mtrr_reset(void)
{
    mtrr_test_lp(&mtrr_captures[0],
                 MTRR_TEST_APIC | LAPISID_APIC_BASE_AE | LAPISID_APIC_BASE_BSC);
    mtrr_test_lp(&mtrr_captures[1], MTRR_TEST_APIC | LAPISID_APIC_BASE_AE);
}

/* The gate's capability for two LPs of the lab model with SYSCFG syscfg on
 * both, and the fixture's MTRR captures. */
static int mtrr_fixture(uint64_t syscfg, lapisid_svm_capability *capability)
{
    REQUIRE(npt_gate_capability(2, 0, syscfg, capability) == 0);
    REQUIRE(capability->physical_address_bits == 48 &&
            capability->effective_physical_address_bits == 48);
    mtrr_reset();
    return 0;
}

/* Variable pair 4 on both LPs. */
static void mtrr_pair4(uint64_t base, uint64_t mask)
{
    mtrr_captures[0].variable_base[4] = base;
    mtrr_captures[1].variable_base[4] = base;
    mtrr_captures[0].variable_mask[4] = mask;
    mtrr_captures[1].variable_mask[4] = mask;
}

/* Build succeeds with the OK report, writing exactly the map of these runs,
 * APIC page and mode, which passes lapisid_mtrr_map_check. */
static int mtrr_build_is(const lapisid_svm_capability *capability,
                         const uint64_t *pairs, uint32_t count, uint64_t apic,
                         uint32_t x2apic)
{
    static lapisid_mtrr_map expected;
    lapisid_mtrr_map_report report;
    uint32_t i;
    memset(&expected, 0, sizeof(expected));
    for (i = 0; i < count; ++i) {
        expected.runs[i].start = pairs[2u * i];
        expected.runs[i].type = (uint8_t)pairs[2u * i + 1u];
    }
    expected.local_apic_base = apic;
    expected.run_count = count;
    expected.physical_address_bits = 48;
    expected.logical_processor_count = 2;
    expected.x2apic_mode = x2apic;
    expected.built = 1;
    memset(&mtrr_test_map, 0xa5, sizeof(mtrr_test_map));
    report.reason = (lapisid_mtrr_map_reason)99;
    report.logical_processor_index = 0;
    REQUIRE(lapisid_mtrr_map_build(capability, svm_captures, mtrr_captures, 2,
            &mtrr_test_map, &report) == LAPISID_STATUS_OK);
    REQUIRE(report.reason == LAPISID_MTRR_MAP_OK &&
            report.logical_processor_index == LAPISID_LP_INDEX_UNKNOWN);
    REQUIRE(memcmp(&mtrr_test_map, &expected, sizeof(expected)) == 0);
    REQUIRE(lapisid_mtrr_map_check(&mtrr_test_map) == LAPISID_STATUS_OK);
    return 0;
}

/* Build fails with status, reason and LP, with and without a report, and
 * writes nothing to the map. */
static int mtrr_build_fails(const lapisid_svm_capability *capability,
                            uint32_t count, lapisid_status status,
                            lapisid_mtrr_map_reason reason, uint32_t lp)
{
    static unsigned char before[sizeof(lapisid_mtrr_map)];
    lapisid_mtrr_map_report report;
    memset(&mtrr_test_map, 0x5a, sizeof(mtrr_test_map));
    memcpy(before, &mtrr_test_map, sizeof(before));
    report.reason = (lapisid_mtrr_map_reason)99;
    report.logical_processor_index = UINT32_C(0x1234);
    REQUIRE(lapisid_mtrr_map_build(capability, svm_captures, mtrr_captures,
            count, &mtrr_test_map, &report) == status);
    REQUIRE(report.reason == reason && report.logical_processor_index == lp);
    REQUIRE(memcmp(&mtrr_test_map, before, sizeof(before)) == 0);
    REQUIRE(lapisid_mtrr_map_build(capability, svm_captures, mtrr_captures,
            count, &mtrr_test_map, (lapisid_mtrr_map_report *)0) == status);
    REQUIRE(memcmp(&mtrr_test_map, before, sizeof(before)) == 0);
    return 0;
}

/* The fixture with one change fails as AUDIT_REQUIRED with reason at lp. */
#define MTRR_FAILS(capability, change, reason, lp) do { \
    mtrr_reset(); \
    change; \
    REQUIRE(mtrr_build_fails(capability, 2, LAPISID_STATUS_AUDIT_REQUIRED, \
            reason, lp) == 0); \
} while (0)

/* Build with these arguments returns status and reports reason for no LP. */
static int mtrr_arguments_fail(const lapisid_svm_capability *capability,
    const lapisid_svm_lp_capture *svm, const lapisid_mtrr_lp_capture *mtrr,
    uint32_t count, lapisid_mtrr_map *map, lapisid_status status,
    lapisid_mtrr_map_reason reason)
{
    lapisid_mtrr_map_report report;
    report.reason = (lapisid_mtrr_map_reason)99;
    report.logical_processor_index = 0;
    REQUIRE(lapisid_mtrr_map_build(capability, svm, mtrr, count, map,
            &report) == status);
    REQUIRE(report.reason == reason &&
            report.logical_processor_index == LAPISID_LP_INDEX_UNKNOWN);
    REQUIRE(lapisid_mtrr_map_build(capability, svm, mtrr, count, map,
            (lapisid_mtrr_map_report *)0) == status);
    return 0;
}

/* Each of the 88 fixed ranges where Table 7-7 places it: byte k of fixed
 * register r covers step[r] bytes from base[r] + step[r] * k. With every
 * range WB but that one UC, the range is a UC run of its own. */
static int mtrr_fixed_layout(const lapisid_svm_capability *capability)
{
    static const uint64_t base[LAPISID_MTRR_FIXED_COUNT] = {
        UINT64_C(0x00000), UINT64_C(0x80000), UINT64_C(0xa0000),
        UINT64_C(0xc0000), UINT64_C(0xc8000), UINT64_C(0xd0000),
        UINT64_C(0xd8000), UINT64_C(0xe0000), UINT64_C(0xe8000),
        UINT64_C(0xf0000), UINT64_C(0xf8000)
    };
    static const uint64_t step[LAPISID_MTRR_FIXED_COUNT] = {
        UINT64_C(0x10000), UINT64_C(0x4000), UINT64_C(0x4000),
        UINT64_C(0x1000), UINT64_C(0x1000), UINT64_C(0x1000),
        UINT64_C(0x1000), UINT64_C(0x1000), UINT64_C(0x1000),
        UINT64_C(0x1000), UINT64_C(0x1000)
    };
    uint8_t type = 0;
    uint64_t end = 0;
    uint32_t r;
    uint32_t k;
    uint32_t lp;
    uint32_t n;
    for (r = 0; r < LAPISID_MTRR_FIXED_COUNT; ++r) {
        for (k = 0; k < 8u; ++k) {
            const uint64_t start = base[r] + step[r] * k;
            mtrr_reset();
            for (lp = 0; lp < 2u; ++lp) {
                for (n = 0; n < LAPISID_MTRR_FIXED_COUNT; ++n)
                    mtrr_captures[lp].fixed[n] = UINT64_C(0x0606060606060606);
                mtrr_captures[lp].fixed[r] &= ~(UINT64_C(0xff) << (8u * k));
            }
            REQUIRE(lapisid_mtrr_map_build(capability, svm_captures,
                    mtrr_captures, 2, &mtrr_test_map,
                    (lapisid_mtrr_map_report *)0) == LAPISID_STATUS_OK);
            REQUIRE(lapisid_mtrr_map_type(&mtrr_test_map, start, &type,
                    &end) == LAPISID_STATUS_OK);
            REQUIRE(type == MTRR_UC && end == start + step[r]);
            if (start != 0) {
                REQUIRE(lapisid_mtrr_map_type(&mtrr_test_map, start - 1u,
                        &type, &end) == LAPISID_STATUS_OK);
                REQUIRE(type == MTRR_WB && end == start);
            }
            REQUIRE(lapisid_mtrr_map_type(&mtrr_test_map, start + step[r],
                    &type, &end) == LAPISID_STATUS_OK);
            REQUIRE(type == MTRR_WB && end == UINT64_C(0xd0000000));
        }
    }
    return 0;
}

static int test_mtrr_map_build(void)
{
    lapisid_svm_capability capability;
    lapisid_svm_capability before;
    lapisid_svm_capability other;
    uint8_t type = 0;
    uint64_t end = 0;
    uint32_t i;
    REQUIRE(sizeof(lapisid_mtrr_run) == 16 && sizeof(lapisid_mtrr_map) == 2080 &&
            sizeof(lapisid_mtrr_lp_capture) == 288 &&
            sizeof(lapisid_mtrr_map_report) == 8 &&
            sizeof(lapisid_npt_source_range) == 24);
    REQUIRE(mtrr_fixture(MTRR_TEST_SYSCFG, &capability) == 0);
    memcpy(&before, &capability, sizeof(before));
    memcpy(mtrr_captures_before, mtrr_captures, sizeof(mtrr_captures_before));
    REQUIRE(mtrr_build_is(&capability, mtrr_runs_fixture, MTRR_TEST_RUNS,
            MTRR_TEST_APIC, 0) == 0);
    REQUIRE(memcmp(&capability, &before, sizeof(before)) == 0);
    REQUIRE(memcmp(mtrr_captures, mtrr_captures_before,
            sizeof(mtrr_captures)) == 0);
    /* The type of every run's first and last byte, and the end of its run. */
    for (i = 0; i < MTRR_TEST_RUNS; ++i) {
        const uint64_t start = mtrr_runs_fixture[2u * i];
        const uint64_t next = i + 1u < MTRR_TEST_RUNS ?
            mtrr_runs_fixture[2u * i + 2u] : MTRR_TEST_LIMIT;
        REQUIRE(lapisid_mtrr_map_type(&mtrr_test_map, start, &type, &end) ==
                LAPISID_STATUS_OK);
        REQUIRE(type == mtrr_runs_fixture[2u * i + 1u] && end == next);
        REQUIRE(lapisid_mtrr_map_type(&mtrr_test_map, next - 1u, &type, &end) ==
                LAPISID_STATUS_OK);
        REQUIRE(type == mtrr_runs_fixture[2u * i + 1u] && end == next);
    }

    /* Memory encryption lowers the effective width to 43, not the MTRRs'
     * width: masks and the map stay at the 48 physical bits. */
    REQUIRE(npt_gate_capability(2, 0, MTRR_TEST_SYSCFG |
            LAPISID_SYSCFG_MEM_ENCRYPTION_MODE_EN, &other) == 0);
    REQUIRE(other.physical_address_bits == 48 &&
            other.effective_physical_address_bits == 43);
    REQUIRE(mtrr_build_is(&other, mtrr_runs_fixture, MTRR_TEST_RUNS,
            MTRR_TEST_APIC, 0) == 0);
    REQUIRE(mtrr_fixture(MTRR_TEST_SYSCFG, &capability) == 0);

    /* x2APIC mode on both LPs. */
    mtrr_captures[0].apic_base |= LAPISID_APIC_BASE_EXTD;
    mtrr_captures[1].apic_base |= LAPISID_APIC_BASE_EXTD;
    REQUIRE(mtrr_build_is(&capability, mtrr_runs_fixture, MTRR_TEST_RUNS,
            MTRR_TEST_APIC, 1) == 0);

    /* Raw values that differ between the LPs without changing a type: LP 1
     * repeats range 0 in pair 4, has pair 5 full of bits but V clear, sets
     * TOP_MEM2 bits outside 51:23, and mask bits 51:48 of pair 0 (the 52-bit
     * form of the mask); BSC differs already. */
    mtrr_reset();
    mtrr_captures[1].variable_base[4] = mtrr_captures[1].variable_base[0];
    mtrr_captures[1].variable_mask[4] = mtrr_captures[1].variable_mask[0];
    mtrr_captures[1].variable_base[5] = ~UINT64_C(0);
    mtrr_captures[1].variable_mask[5] = ~LAPISID_MTRR_MASK_VALID;
    mtrr_captures[1].top_mem2 |= UINT64_C(0xfff00000007fffff);
    mtrr_captures[1].variable_mask[0] |= UINT64_C(0x000f000000000000);
    REQUIRE(mtrr_build_is(&capability, mtrr_runs_fixture, MTRR_TEST_RUNS,
            MTRR_TEST_APIC, 0) == 0);

    /* VCNT 4, the pairs from 4 on 0. */
    mtrr_reset();
    mtrr_captures[0].mtrr_cap = UINT64_C(0x504);
    mtrr_captures[1].mtrr_cap = UINT64_C(0x504);
    REQUIRE(mtrr_build_is(&capability, mtrr_runs_fixture, MTRR_TEST_RUNS,
            MTRR_TEST_APIC, 0) == 0);

    /* MtrrFixDramModEn on LP 1 only, which the gate allows: RdMem and WrMem
     * read as written there and are not interpreted. On LP 0, whose bit is
     * clear, they cannot read as 1. */
    mtrr_reset();
    svm_captures[1].syscfg |= LAPISID_SYSCFG_MTRR_FIX_DRAM_MOD_EN;
    REQUIRE(svm_gate_passes(2, &other) == 0);
    mtrr_captures[1].fixed[0] |= UINT64_C(0x1818181818181818);
    mtrr_captures[1].fixed[10] |= UINT64_C(0x1800000000000000);
    REQUIRE(mtrr_build_is(&other, mtrr_runs_fixture, MTRR_TEST_RUNS,
            MTRR_TEST_APIC, 0) == 0);
    mtrr_captures[0].fixed[0] |= UINT64_C(0x08);
    REQUIRE(mtrr_build_fails(&other, 2, LAPISID_STATUS_AUDIT_REQUIRED,
            LAPISID_MTRR_MAP_FIXED_INVALID, 0) == 0);
    svm_captures[1].syscfg = MTRR_TEST_SYSCFG;

    /* MTRRdefType.E clear: every address UC, and nothing that would set a
     * type is checked: the type field, the fixed ranges, valid pairs. */
    mtrr_reset();
    for (i = 0; i < 2u; ++i) {
        mtrr_captures[i].mtrr_def_type = UINT64_C(0x402);
        mtrr_captures[i].fixed[2] = UINT64_C(0xe0e0e0e0e0e0e0e2);
        mtrr_captures[i].variable_base[4] = UINT64_C(0xfff0000000000f02);
        mtrr_captures[i].variable_mask[4] = UINT64_C(0xfff0000000000fff);
    }
    REQUIRE(mtrr_build_is(&capability, mtrr_runs_disabled,
            MTRR_PAIRS(mtrr_runs_disabled), MTRR_TEST_APIC, 0) == 0);

    /* FE clear: no fixed ranges, whatever their bytes hold. */
    mtrr_reset();
    for (i = 0; i < 2u; ++i) {
        mtrr_captures[i].mtrr_def_type = UINT64_C(0x800);
        mtrr_captures[i].fixed[2] = UINT64_C(0xe0e0e0e0e0e0e0e2);
    }
    REQUIRE(mtrr_build_is(&capability, mtrr_runs_no_fixed,
            MTRR_PAIRS(mtrr_runs_no_fixed), MTRR_TEST_APIC, 0) == 0);
    /* MTRRcap.FIX clear with every fixed-range register 0: the same with FE
     * set. */
    mtrr_reset();
    for (i = 0; i < 2u; ++i) {
        mtrr_captures[i].mtrr_cap = UINT64_C(0x408);
        memset(mtrr_captures[i].fixed, 0, sizeof(mtrr_captures[i].fixed));
    }
    REQUIRE(mtrr_build_is(&capability, mtrr_runs_no_fixed,
            MTRR_PAIRS(mtrr_runs_no_fixed), MTRR_TEST_APIC, 0) == 0);

    REQUIRE(mtrr_fixed_layout(&capability) == 0);
    /* A variable range overrides the default WB below TOP_MEM2. */
    mtrr_reset();
    mtrr_pair4(UINT64_C(0x100000000), UINT64_C(0x0000fffffffff800));
    REQUIRE(mtrr_build_is(&capability, mtrr_runs_tom2_hole,
            MTRR_PAIRS(mtrr_runs_tom2_hole), MTRR_TEST_APIC, 0) == 0);

    /* The fixed ranges take precedence below 1 MByte, over an overlap there
     * that would be undefined: WC over the first MByte of WB range 0. */
    mtrr_reset();
    mtrr_pair4(UINT64_C(0x1), UINT64_C(0x0000fffffff00800));
    REQUIRE(mtrr_build_is(&capability, mtrr_runs_fixture, MTRR_TEST_RUNS,
            MTRR_TEST_APIC, 0) == 0);

    /* Overlaps: WT with only WB gives WT; UC with WB, or with WB and WT,
     * gives UC. */
    mtrr_reset();
    mtrr_pair4(UINT64_C(0x4), UINT64_C(0x0000ffff80000800));
    REQUIRE(mtrr_build_is(&capability, mtrr_runs_wt, MTRR_PAIRS(mtrr_runs_wt),
            MTRR_TEST_APIC, 0) == 0);
    mtrr_reset();
    mtrr_pair4(UINT64_C(0xc0000000), UINT64_C(0x0000fffff0000800));
    REQUIRE(mtrr_build_is(&capability, mtrr_runs_uc, MTRR_PAIRS(mtrr_runs_uc),
            MTRR_TEST_APIC, 0) == 0);
    for (i = 0; i < 2u; ++i) {
        mtrr_captures[i].variable_base[5] = UINT64_C(0xc0000004);
        mtrr_captures[i].variable_mask[5] = UINT64_C(0x0000fffff0000800);
    }
    REQUIRE(mtrr_build_is(&capability, mtrr_runs_uc, MTRR_PAIRS(mtrr_runs_uc),
            MTRR_TEST_APIC, 0) == 0);

    /* The APIC page in WB memory, made UC by a 4-KByte variable range. */
    mtrr_reset();
    mtrr_pair4(UINT64_C(0xc0000000), UINT64_C(0x0000fffffffff800));
    mtrr_captures[0].apic_base = UINT64_C(0xc0000900);
    mtrr_captures[1].apic_base = UINT64_C(0xc0000800);
    REQUIRE(mtrr_build_is(&capability, mtrr_runs_apic_range,
            MTRR_PAIRS(mtrr_runs_apic_range), UINT64_C(0xc0000000), 0) == 0);

    /* TOP_MEM2 at 4 GBytes makes nothing WB; one 8-MByte unit above it, 8
     * MBytes; at or above 2^48, everything from 4 GBytes. */
    mtrr_reset();
    mtrr_captures[0].top_mem2 = UINT64_C(0x100000000);
    mtrr_captures[1].top_mem2 = UINT64_C(0x100000000);
    REQUIRE(mtrr_build_is(&capability, mtrr_runs_no_tom2,
            MTRR_PAIRS(mtrr_runs_no_tom2), MTRR_TEST_APIC, 0) == 0);
    mtrr_captures[0].top_mem2 = UINT64_C(0x100800000);
    mtrr_captures[1].top_mem2 = UINT64_C(0x100800000);
    REQUIRE(mtrr_build_is(&capability, mtrr_runs_tom2_unit,
            MTRR_PAIRS(mtrr_runs_tom2_unit), MTRR_TEST_APIC, 0) == 0);
    mtrr_captures[0].top_mem2 = UINT64_C(0x0001000000000000);
    mtrr_captures[1].top_mem2 = UINT64_C(0x000ffffff8000000);
    REQUIRE(mtrr_build_is(&capability, mtrr_runs_tom2_end,
            MTRR_PAIRS(mtrr_runs_tom2_end), MTRR_TEST_APIC, 0) == 0);

    /* Without Tom2ForceMemTypeWB TOP_MEM2 is not read, with or without
     * MtrrTom2En; without MtrrTom2En, Tom2ForceMemTypeWB is not read while
     * MTRRdefType.E is clear. */
    REQUIRE(mtrr_fixture(UINT64_C(0x00340000), &other) == 0);
    mtrr_captures[1].top_mem2 = ~UINT64_C(0);
    REQUIRE(mtrr_build_is(&other, mtrr_runs_no_tom2,
            MTRR_PAIRS(mtrr_runs_no_tom2), MTRR_TEST_APIC, 0) == 0);
    REQUIRE(mtrr_fixture(UINT64_C(0x00140000), &other) == 0);
    REQUIRE(mtrr_build_is(&other, mtrr_runs_no_tom2,
            MTRR_PAIRS(mtrr_runs_no_tom2), MTRR_TEST_APIC, 0) == 0);
    REQUIRE(mtrr_fixture(UINT64_C(0x00540000), &other) == 0);
    mtrr_captures[0].mtrr_def_type = UINT64_C(0x400);
    mtrr_captures[1].mtrr_def_type = UINT64_C(0x400);
    REQUIRE(mtrr_build_is(&other, mtrr_runs_disabled,
            MTRR_PAIRS(mtrr_runs_disabled), MTRR_TEST_APIC, 0) == 0);
    return 0;
}

static int test_mtrr_map_failures(void)
{
    static struct {
        lapisid_mtrr_lp_capture captures[2];
        lapisid_mtrr_map_report report;
    } report_after;
    static struct {
        lapisid_mtrr_map_report report;
        lapisid_mtrr_lp_capture captures[2];
    } report_before;
    static struct {
        lapisid_mtrr_lp_capture captures[2];
        lapisid_mtrr_map map;
    } map_after;
    static unsigned char map_before[sizeof(lapisid_mtrr_map)];
    lapisid_svm_capability capability;
    lapisid_svm_capability bad;
    lapisid_svm_capability other;
    const lapisid_status invalid = LAPISID_STATUS_INVALID_ARGUMENT;
    const lapisid_mtrr_map_reason argument = LAPISID_MTRR_MAP_INVALID_ARGUMENT;
    const uint32_t none = LAPISID_LP_INDEX_UNKNOWN;
    REQUIRE(mtrr_fixture(MTRR_TEST_SYSCFG, &capability) == 0);

    /* Step 1, NULL arguments; a NULL array is not a range at 0, even with
     * the largest count. */
    memset(&mtrr_test_map, 0x5a, sizeof(mtrr_test_map));
    memcpy(map_before, &mtrr_test_map, sizeof(map_before));
    REQUIRE(mtrr_arguments_fail((const lapisid_svm_capability *)0, svm_captures,
            mtrr_captures, 2, &mtrr_test_map, invalid, argument) == 0);
    REQUIRE(mtrr_arguments_fail(&capability, (const lapisid_svm_lp_capture *)0,
            mtrr_captures, 2, &mtrr_test_map, invalid, argument) == 0);
    REQUIRE(mtrr_arguments_fail(&capability, svm_captures,
            (const lapisid_mtrr_lp_capture *)0, 2, &mtrr_test_map, invalid,
            argument) == 0);
    REQUIRE(mtrr_arguments_fail(&capability, svm_captures, mtrr_captures, 2,
            (lapisid_mtrr_map *)0, invalid, argument) == 0);
    REQUIRE(mtrr_arguments_fail(&capability, (const lapisid_svm_lp_capture *)0,
            (const lapisid_mtrr_lp_capture *)0, UINT32_C(0xffffffff),
            &mtrr_test_map, invalid, argument) == 0);
    REQUIRE(memcmp(&mtrr_test_map, map_before, sizeof(map_before)) == 0);
    /* Step 2, the capability, before the count and the placement; after
     * the NULL checks. */
    memcpy(&bad, &capability, sizeof(bad));
    bad.logical_processor_count = 0;
    REQUIRE(lapisid_svm_capability_check(&bad) != LAPISID_STATUS_OK);
    REQUIRE(mtrr_arguments_fail(&bad, svm_captures, mtrr_captures, 2,
            &mtrr_test_map, LAPISID_STATUS_UNSUPPORTED,
            LAPISID_MTRR_MAP_CAPABILITY_INVALID) == 0);
    REQUIRE(mtrr_arguments_fail(&bad, svm_captures, mtrr_captures, 3,
            &mtrr_test_map, LAPISID_STATUS_UNSUPPORTED,
            LAPISID_MTRR_MAP_CAPABILITY_INVALID) == 0);
    REQUIRE(mtrr_arguments_fail(&bad, svm_captures, mtrr_captures, 2,
            (lapisid_mtrr_map *)0, invalid, argument) == 0);
    /* Step 3, a capture for every LP the gate checked, no more. */
    REQUIRE(mtrr_arguments_fail(&capability, svm_captures, mtrr_captures, 0,
            &mtrr_test_map, invalid, argument) == 0);
    REQUIRE(mtrr_arguments_fail(&capability, svm_captures, mtrr_captures, 1,
            &mtrr_test_map, invalid, argument) == 0);
    REQUIRE(mtrr_arguments_fail(&capability, svm_captures, mtrr_captures, 3,
            &mtrr_test_map, invalid, argument) == 0);
    REQUIRE(memcmp(&mtrr_test_map, map_before, sizeof(map_before)) == 0);
    /* Step 3, *map over an input: reported, the input unchanged. */
    memcpy(&mtrr_alias.capability, &capability, sizeof(capability));
    REQUIRE(mtrr_arguments_fail(&mtrr_alias.capability, svm_captures,
            mtrr_captures, 2, &mtrr_alias.map, invalid, argument) == 0);
    REQUIRE(memcmp(&mtrr_alias.capability, &capability, sizeof(capability)) == 0);
    memcpy(mtrr_alias.svm, svm_captures, sizeof(mtrr_alias.svm));
    REQUIRE(mtrr_arguments_fail(&capability, mtrr_alias.svm, mtrr_captures, 2,
            &mtrr_alias.map, invalid, argument) == 0);
    REQUIRE(memcmp(mtrr_alias.svm, svm_captures, sizeof(mtrr_alias.svm)) == 0);
    memcpy(mtrr_alias.mtrr, mtrr_captures, sizeof(mtrr_alias.mtrr));
    REQUIRE(mtrr_arguments_fail(&capability, svm_captures, mtrr_alias.mtrr, 2,
            &mtrr_alias.map, invalid, argument) == 0);
    REQUIRE(memcmp(mtrr_alias.mtrr, mtrr_captures, sizeof(mtrr_alias.mtrr)) == 0);
    /* The report over an input or *map: refused before anything is
     * written, the report included. */
    memcpy(&mtrr_alias.capability, &capability, sizeof(capability));
    REQUIRE(lapisid_mtrr_map_build(&mtrr_alias.capability, svm_captures,
            mtrr_captures, 2, &mtrr_test_map, &mtrr_alias.report) == invalid);
    REQUIRE(memcmp(&mtrr_alias.capability, &capability, sizeof(capability)) == 0);
    memcpy(mtrr_alias.svm, svm_captures, sizeof(mtrr_alias.svm));
    REQUIRE(lapisid_mtrr_map_build(&capability, mtrr_alias.svm, mtrr_captures,
            2, &mtrr_test_map, &mtrr_alias.report) == invalid);
    REQUIRE(memcmp(mtrr_alias.svm, svm_captures, sizeof(mtrr_alias.svm)) == 0);
    memcpy(mtrr_alias.mtrr, mtrr_captures, sizeof(mtrr_alias.mtrr));
    REQUIRE(lapisid_mtrr_map_build(&capability, svm_captures, mtrr_alias.mtrr,
            2, &mtrr_test_map, &mtrr_alias.report) == invalid);
    REQUIRE(memcmp(mtrr_alias.mtrr, mtrr_captures, sizeof(mtrr_alias.mtrr)) == 0);
    REQUIRE(memcmp(&mtrr_test_map, map_before, sizeof(map_before)) == 0);
    memset(&mtrr_alias.map, 0x5a, sizeof(mtrr_alias.map));
    REQUIRE(lapisid_mtrr_map_build(&capability, svm_captures, mtrr_captures, 2,
            &mtrr_alias.map, &mtrr_alias.report) == invalid);
    REQUIRE(memcmp(&mtrr_alias.map, map_before, sizeof(map_before)) == 0);
    /* Placed next to an input, not over it, both succeed. */
    memcpy(report_after.captures, mtrr_captures, sizeof(report_after.captures));
    REQUIRE(lapisid_mtrr_map_build(&capability, svm_captures,
            report_after.captures, 2, &mtrr_test_map, &report_after.report) ==
            LAPISID_STATUS_OK);
    REQUIRE(report_after.report.reason == LAPISID_MTRR_MAP_OK);
    memcpy(report_before.captures, mtrr_captures,
           sizeof(report_before.captures));
    REQUIRE(lapisid_mtrr_map_build(&capability, svm_captures,
            report_before.captures, 2, &mtrr_test_map, &report_before.report) ==
            LAPISID_STATUS_OK);
    REQUIRE(report_before.report.reason == LAPISID_MTRR_MAP_OK);
    memcpy(map_after.captures, mtrr_captures, sizeof(map_after.captures));
    REQUIRE(lapisid_mtrr_map_build(&capability, svm_captures, map_after.captures,
            2, &map_after.map, (lapisid_mtrr_map_report *)0) == LAPISID_STATUS_OK);
    REQUIRE(lapisid_mtrr_map_check(&map_after.map) == LAPISID_STATUS_OK);

    /* MTRRcap: reserved bits 9 and 63:11, VCNT above 8. */
    MTRR_FAILS(&capability, mtrr_captures[1].mtrr_cap |= UINT64_C(1) << 9,
               LAPISID_MTRR_MAP_CAP_INVALID, 1);
    MTRR_FAILS(&capability, mtrr_captures[1].mtrr_cap |= UINT64_C(1) << 11,
               LAPISID_MTRR_MAP_CAP_INVALID, 1);
    MTRR_FAILS(&capability, mtrr_captures[1].mtrr_cap |= UINT64_C(1) << 63,
               LAPISID_MTRR_MAP_CAP_INVALID, 1);
    MTRR_FAILS(&capability, mtrr_captures[1].mtrr_cap = UINT64_C(0x509),
               LAPISID_MTRR_MAP_CAP_INVALID, 1);
    MTRR_FAILS(&capability, mtrr_captures[0].mtrr_cap = UINT64_C(0x5ff),
               LAPISID_MTRR_MAP_CAP_INVALID, 0);
    /* MTRRdefType: MBZ bits 9:8 and 63:12, with or without E; while E is
     * set, a type that is no MTRR type or WC without MTRRcap.WC. */
    MTRR_FAILS(&capability, mtrr_captures[1].mtrr_def_type |= UINT64_C(1) << 8,
               LAPISID_MTRR_MAP_DEF_TYPE_INVALID, 1);
    MTRR_FAILS(&capability, mtrr_captures[1].mtrr_def_type |= UINT64_C(1) << 9,
               LAPISID_MTRR_MAP_DEF_TYPE_INVALID, 1);
    MTRR_FAILS(&capability, mtrr_captures[1].mtrr_def_type |= UINT64_C(1) << 12,
               LAPISID_MTRR_MAP_DEF_TYPE_INVALID, 1);
    MTRR_FAILS(&capability, mtrr_captures[1].mtrr_def_type |= UINT64_C(1) << 63,
               LAPISID_MTRR_MAP_DEF_TYPE_INVALID, 1);
    MTRR_FAILS(&capability, mtrr_captures[1].mtrr_def_type = UINT64_C(0x1000),
               LAPISID_MTRR_MAP_DEF_TYPE_INVALID, 1);
    MTRR_FAILS(&capability, mtrr_captures[1].mtrr_def_type = UINT64_C(0xc02),
               LAPISID_MTRR_MAP_DEF_TYPE_INVALID, 1);
    MTRR_FAILS(&capability, mtrr_captures[1].mtrr_def_type = UINT64_C(0xc03),
               LAPISID_MTRR_MAP_DEF_TYPE_INVALID, 1);
    MTRR_FAILS(&capability, mtrr_captures[1].mtrr_def_type = UINT64_C(0xc07),
               LAPISID_MTRR_MAP_DEF_TYPE_INVALID, 1);
    MTRR_FAILS(&capability, mtrr_captures[1].mtrr_def_type = UINT64_C(0xc08),
               LAPISID_MTRR_MAP_DEF_TYPE_INVALID, 1);
    MTRR_FAILS(&capability, mtrr_captures[1].mtrr_def_type = UINT64_C(0xcff),
               LAPISID_MTRR_MAP_DEF_TYPE_INVALID, 1);
    MTRR_FAILS(&capability, (mtrr_captures[1].mtrr_cap = UINT64_C(0x108),
               mtrr_captures[1].mtrr_def_type = UINT64_C(0xc01)),
               LAPISID_MTRR_MAP_DEF_TYPE_INVALID, 1);
    /* The MTRR types are default types: then the APIC page is not UC. */
    MTRR_FAILS(&capability, (mtrr_captures[0].mtrr_def_type = UINT64_C(0xc01),
               mtrr_captures[1].mtrr_def_type = UINT64_C(0xc01)),
               LAPISID_MTRR_MAP_APIC_NOT_UNCACHEABLE, none);
    MTRR_FAILS(&capability, (mtrr_captures[0].mtrr_def_type = UINT64_C(0xc04),
               mtrr_captures[1].mtrr_def_type = UINT64_C(0xc04)),
               LAPISID_MTRR_MAP_APIC_NOT_UNCACHEABLE, none);
    MTRR_FAILS(&capability, (mtrr_captures[0].mtrr_def_type = UINT64_C(0xc05),
               mtrr_captures[1].mtrr_def_type = UINT64_C(0xc05)),
               LAPISID_MTRR_MAP_APIC_NOT_UNCACHEABLE, none);
    MTRR_FAILS(&capability, (mtrr_captures[0].mtrr_def_type = UINT64_C(0xc06),
               mtrr_captures[1].mtrr_def_type = UINT64_C(0xc06)),
               LAPISID_MTRR_MAP_APIC_NOT_UNCACHEABLE, none);
    /* Fixed ranges in effect: reserved bits 7:5 of any byte, RdMem or WrMem
     * while MtrrFixDramModEn is clear, no MTRR type, WC without
     * MTRRcap.WC. Without MTRRcap.FIX every register must be 0, E clear or
     * not. */
    MTRR_FAILS(&capability, mtrr_captures[1].fixed[0] |= UINT64_C(0x20),
               LAPISID_MTRR_MAP_FIXED_INVALID, 1);
    MTRR_FAILS(&capability, mtrr_captures[1].fixed[5] |= UINT64_C(0x40) << 24,
               LAPISID_MTRR_MAP_FIXED_INVALID, 1);
    MTRR_FAILS(&capability, mtrr_captures[1].fixed[10] |= UINT64_C(0x80) << 56,
               LAPISID_MTRR_MAP_FIXED_INVALID, 1);
    MTRR_FAILS(&capability, mtrr_captures[1].fixed[2] |= UINT64_C(0x10),
               LAPISID_MTRR_MAP_FIXED_INVALID, 1);
    MTRR_FAILS(&capability, mtrr_captures[1].fixed[2] |= UINT64_C(0x08) << 8,
               LAPISID_MTRR_MAP_FIXED_INVALID, 1);
    MTRR_FAILS(&capability, mtrr_captures[1].fixed[2] |= UINT64_C(0x02),
               LAPISID_MTRR_MAP_FIXED_INVALID, 1);
    MTRR_FAILS(&capability, mtrr_captures[1].fixed[2] |= UINT64_C(0x03) << 16,
               LAPISID_MTRR_MAP_FIXED_INVALID, 1);
    MTRR_FAILS(&capability, mtrr_captures[1].fixed[6] |= UINT64_C(0x07) << 40,
               LAPISID_MTRR_MAP_FIXED_INVALID, 1);
    MTRR_FAILS(&capability, (mtrr_captures[1].mtrr_cap = UINT64_C(0x108),
               mtrr_captures[1].fixed[2] |= UINT64_C(0x01)),
               LAPISID_MTRR_MAP_FIXED_INVALID, 1);
    MTRR_FAILS(&capability, mtrr_captures[1].mtrr_cap = UINT64_C(0x408),
               LAPISID_MTRR_MAP_FIXED_INVALID, 1);
    MTRR_FAILS(&capability, (mtrr_captures[1].mtrr_cap = UINT64_C(0x408),
               mtrr_captures[1].mtrr_def_type = UINT64_C(0)),
               LAPISID_MTRR_MAP_FIXED_INVALID, 1);
    MTRR_FAILS(&capability, mtrr_captures[0].fixed[7] |= UINT64_C(0x20) << 56,
               LAPISID_MTRR_MAP_FIXED_INVALID, 0);
    /* Variable pairs with V set: MBZ bits, no MTRR type, WC without
     * MTRRcap.WC, a base at or above 2^48, mask bits 51:48 neither all set
     * nor all clear, a mask not contiguous from the top, a base not aligned
     * to the size. Pairs at or above VCNT must be 0, E clear or not. */
    MTRR_FAILS(&capability, mtrr_captures[1].variable_base[0] |= UINT64_C(1) << 8,
               LAPISID_MTRR_MAP_VARIABLE_INVALID, 1);
    MTRR_FAILS(&capability, mtrr_captures[1].variable_base[0] |= UINT64_C(1) << 11,
               LAPISID_MTRR_MAP_VARIABLE_INVALID, 1);
    MTRR_FAILS(&capability, mtrr_captures[1].variable_base[0] |= UINT64_C(1) << 52,
               LAPISID_MTRR_MAP_VARIABLE_INVALID, 1);
    MTRR_FAILS(&capability, mtrr_captures[1].variable_base[0] |= UINT64_C(1) << 63,
               LAPISID_MTRR_MAP_VARIABLE_INVALID, 1);
    MTRR_FAILS(&capability, mtrr_captures[1].variable_mask[0] |= UINT64_C(1),
               LAPISID_MTRR_MAP_VARIABLE_INVALID, 1);
    MTRR_FAILS(&capability, mtrr_captures[1].variable_mask[0] |= UINT64_C(1) << 10,
               LAPISID_MTRR_MAP_VARIABLE_INVALID, 1);
    MTRR_FAILS(&capability, mtrr_captures[1].variable_mask[0] |= UINT64_C(1) << 52,
               LAPISID_MTRR_MAP_VARIABLE_INVALID, 1);
    MTRR_FAILS(&capability, mtrr_captures[1].variable_mask[0] |= UINT64_C(1) << 63,
               LAPISID_MTRR_MAP_VARIABLE_INVALID, 1);
    MTRR_FAILS(&capability, mtrr_captures[1].variable_base[2] = UINT64_C(0xc0000002),
               LAPISID_MTRR_MAP_VARIABLE_INVALID, 1);
    MTRR_FAILS(&capability, mtrr_captures[1].variable_base[2] = UINT64_C(0xc0000003),
               LAPISID_MTRR_MAP_VARIABLE_INVALID, 1);
    MTRR_FAILS(&capability, mtrr_captures[1].variable_base[2] = UINT64_C(0xc0000007),
               LAPISID_MTRR_MAP_VARIABLE_INVALID, 1);
    MTRR_FAILS(&capability, mtrr_captures[1].variable_base[2] = UINT64_C(0xc0000080),
               LAPISID_MTRR_MAP_VARIABLE_INVALID, 1);
    MTRR_FAILS(&capability, mtrr_captures[1].mtrr_cap = UINT64_C(0x108),
               LAPISID_MTRR_MAP_VARIABLE_INVALID, 1);
    MTRR_FAILS(&capability,
               mtrr_captures[1].variable_base[2] = UINT64_C(0x0001000000000006),
               LAPISID_MTRR_MAP_VARIABLE_INVALID, 1);
    MTRR_FAILS(&capability, mtrr_captures[1].variable_mask[0] |= UINT64_C(1) << 48,
               LAPISID_MTRR_MAP_VARIABLE_INVALID, 1);
    MTRR_FAILS(&capability, mtrr_captures[1].variable_mask[0] |= UINT64_C(1) << 51,
               LAPISID_MTRR_MAP_VARIABLE_INVALID, 1);
    MTRR_FAILS(&capability,
               mtrr_captures[1].variable_mask[0] |= UINT64_C(0x0007000000000000),
               LAPISID_MTRR_MAP_VARIABLE_INVALID, 1);
    MTRR_FAILS(&capability,
               mtrr_captures[1].variable_mask[0] = UINT64_C(0x0000ffff40000800),
               LAPISID_MTRR_MAP_VARIABLE_INVALID, 1);
    MTRR_FAILS(&capability,
               mtrr_captures[1].variable_mask[0] = UINT64_C(0x0000ffff80001800),
               LAPISID_MTRR_MAP_VARIABLE_INVALID, 1);
    MTRR_FAILS(&capability,
               mtrr_captures[1].variable_mask[0] = UINT64_C(0x00007fff80000800),
               LAPISID_MTRR_MAP_VARIABLE_INVALID, 1);
    MTRR_FAILS(&capability, mtrr_captures[1].variable_base[1] = UINT64_C(0xa0000006),
               LAPISID_MTRR_MAP_VARIABLE_INVALID, 1);
    MTRR_FAILS(&capability, mtrr_captures[1].variable_base[3] = UINT64_C(0xd4000001),
               LAPISID_MTRR_MAP_VARIABLE_INVALID, 1);
    MTRR_FAILS(&capability, mtrr_captures[1].variable_base[2] = UINT64_C(0xc0001006),
               LAPISID_MTRR_MAP_VARIABLE_INVALID, 1);
    MTRR_FAILS(&capability, (mtrr_captures[1].mtrr_cap = UINT64_C(0x504),
               mtrr_captures[1].variable_mask[6] = LAPISID_MTRR_MASK_VALID),
               LAPISID_MTRR_MAP_VARIABLE_INVALID, 1);
    MTRR_FAILS(&capability, (mtrr_captures[1].mtrr_cap = UINT64_C(0x504),
               mtrr_captures[1].variable_base[7] = UINT64_C(1)),
               LAPISID_MTRR_MAP_VARIABLE_INVALID, 1);
    MTRR_FAILS(&capability, mtrr_captures[1].mtrr_cap = UINT64_C(0x503),
               LAPISID_MTRR_MAP_VARIABLE_INVALID, 1);
    MTRR_FAILS(&capability, (mtrr_captures[1].mtrr_cap = UINT64_C(0x503),
               mtrr_captures[1].mtrr_def_type = UINT64_C(0)),
               LAPISID_MTRR_MAP_VARIABLE_INVALID, 1);
    /* TOP_MEM2: Tom2ForceMemTypeWB acting without MtrrTom2En. */
    REQUIRE(mtrr_fixture(UINT64_C(0x00540000), &other) == 0);
    REQUIRE(mtrr_build_fails(&other, 2, LAPISID_STATUS_AUDIT_REQUIRED,
            LAPISID_MTRR_MAP_TOP_MEM2_INVALID, 0) == 0);
    /* After the variable pairs, before APIC_BASE. */
    MTRR_FAILS(&other, mtrr_captures[0].variable_base[0] |= UINT64_C(1) << 8,
               LAPISID_MTRR_MAP_VARIABLE_INVALID, 0);
    MTRR_FAILS(&other, mtrr_captures[0].apic_base |= UINT64_C(1) << 9,
               LAPISID_MTRR_MAP_TOP_MEM2_INVALID, 0);
    REQUIRE(mtrr_fixture(MTRR_TEST_SYSCFG, &capability) == 0);
    /* APIC_BASE: MBZ bits, AE clear with or without EXTD, an ABA at or
     * above 2^48. */
    MTRR_FAILS(&capability, mtrr_captures[1].apic_base |= UINT64_C(1) << 9,
               LAPISID_MTRR_MAP_APIC_BASE_INVALID, 1);
    MTRR_FAILS(&capability, mtrr_captures[1].apic_base |= UINT64_C(1),
               LAPISID_MTRR_MAP_APIC_BASE_INVALID, 1);
    MTRR_FAILS(&capability, mtrr_captures[1].apic_base |= UINT64_C(1) << 7,
               LAPISID_MTRR_MAP_APIC_BASE_INVALID, 1);
    MTRR_FAILS(&capability, mtrr_captures[1].apic_base |= UINT64_C(1) << 52,
               LAPISID_MTRR_MAP_APIC_BASE_INVALID, 1);
    MTRR_FAILS(&capability, mtrr_captures[1].apic_base |= UINT64_C(1) << 63,
               LAPISID_MTRR_MAP_APIC_BASE_INVALID, 1);
    MTRR_FAILS(&capability, mtrr_captures[1].apic_base = MTRR_TEST_APIC,
               LAPISID_MTRR_MAP_APIC_BASE_INVALID, 1);
    MTRR_FAILS(&capability, mtrr_captures[1].apic_base =
               MTRR_TEST_APIC | LAPISID_APIC_BASE_EXTD,
               LAPISID_MTRR_MAP_APIC_BASE_INVALID, 1);
    MTRR_FAILS(&capability,
               mtrr_captures[1].apic_base = UINT64_C(0x0001000000000800),
               LAPISID_MTRR_MAP_APIC_BASE_INVALID, 1);
    MTRR_FAILS(&capability, mtrr_captures[0].apic_base |= UINT64_C(1) << 9,
               LAPISID_MTRR_MAP_APIC_BASE_INVALID, 0);
    /* Undefined overlaps outside the fixed ranges, reported at the first LP
     * that has one: WC with WB, WP with WC, WT with WC, WB with WC, WP with
     * WB, and WT with WB and WC. With FE clear, the overlap below 1 MByte. */
    MTRR_FAILS(&capability, mtrr_pair4(UINT64_C(0x1), UINT64_C(0x0000ffff80000800)),
               LAPISID_MTRR_MAP_OVERLAP_UNDEFINED, 0);
    MTRR_FAILS(&capability,
               mtrr_pair4(UINT64_C(0xd0000005), UINT64_C(0x0000fffff8000800)),
               LAPISID_MTRR_MAP_OVERLAP_UNDEFINED, 0);
    MTRR_FAILS(&capability,
               mtrr_pair4(UINT64_C(0xd0000004), UINT64_C(0x0000fffff8000800)),
               LAPISID_MTRR_MAP_OVERLAP_UNDEFINED, 0);
    MTRR_FAILS(&capability,
               mtrr_pair4(UINT64_C(0xd0000006), UINT64_C(0x0000fffff8000800)),
               LAPISID_MTRR_MAP_OVERLAP_UNDEFINED, 0);
    MTRR_FAILS(&capability, mtrr_pair4(UINT64_C(0x5), UINT64_C(0x0000ffff80000800)),
               LAPISID_MTRR_MAP_OVERLAP_UNDEFINED, 0);
    MTRR_FAILS(&capability,
               mtrr_pair4(UINT64_C(0xc0000004), UINT64_C(0x0000ffffe0000800)),
               LAPISID_MTRR_MAP_OVERLAP_UNDEFINED, 0);
    MTRR_FAILS(&capability,
               (mtrr_pair4(UINT64_C(0x1), UINT64_C(0x0000fffffff00800)),
                mtrr_captures[0].mtrr_def_type = UINT64_C(0x800),
                mtrr_captures[1].mtrr_def_type = UINT64_C(0x800)),
               LAPISID_MTRR_MAP_OVERLAP_UNDEFINED, 0);
    MTRR_FAILS(&capability, (mtrr_captures[1].variable_base[4] = UINT64_C(0x1),
               mtrr_captures[1].variable_mask[4] = UINT64_C(0x0000ffff80000800)),
               LAPISID_MTRR_MAP_OVERLAP_UNDEFINED, 1);
    /* Not uniform: a run start (fixed range), a run type alone (default WT),
     * a run count (no WC range), TOP_MEM2, the APIC page, EXTD. */
    MTRR_FAILS(&capability, mtrr_captures[1].fixed[2] = UINT64_C(0x06),
               LAPISID_MTRR_MAP_NOT_UNIFORM, 1);
    MTRR_FAILS(&capability, mtrr_captures[1].mtrr_def_type = UINT64_C(0xc04),
               LAPISID_MTRR_MAP_NOT_UNIFORM, 1);
    MTRR_FAILS(&capability, mtrr_captures[1].variable_mask[3] = UINT64_C(0),
               LAPISID_MTRR_MAP_NOT_UNIFORM, 1);
    MTRR_FAILS(&capability, mtrr_captures[1].mtrr_def_type = UINT64_C(0x800),
               LAPISID_MTRR_MAP_NOT_UNIFORM, 1);
    MTRR_FAILS(&capability, mtrr_captures[1].top_mem2 = UINT64_C(0x480000000),
               LAPISID_MTRR_MAP_NOT_UNIFORM, 1);
    /* LP 1's runs LP 0's without the last, and LP 0's LP 1's without it. */
    MTRR_FAILS(&capability,
               mtrr_captures[1].top_mem2 = UINT64_C(0x0001000000000000),
               LAPISID_MTRR_MAP_NOT_UNIFORM, 1);
    MTRR_FAILS(&capability,
               mtrr_captures[0].top_mem2 = UINT64_C(0x0001000000000000),
               LAPISID_MTRR_MAP_NOT_UNIFORM, 1);
    MTRR_FAILS(&capability, mtrr_captures[1].apic_base = UINT64_C(0xfee01800),
               LAPISID_MTRR_MAP_NOT_UNIFORM, 1);
    MTRR_FAILS(&capability, mtrr_captures[1].apic_base |= LAPISID_APIC_BASE_EXTD,
               LAPISID_MTRR_MAP_NOT_UNIFORM, 1);
    /* The APIC page in WB (a variable range, or TOP_MEM2), WC or WP memory. */
    MTRR_FAILS(&capability, (mtrr_captures[0].apic_base = UINT64_C(0xc0000900),
               mtrr_captures[1].apic_base = UINT64_C(0xc0000800)),
               LAPISID_MTRR_MAP_APIC_NOT_UNCACHEABLE, none);
    MTRR_FAILS(&capability, (mtrr_captures[0].apic_base = UINT64_C(0x100000900),
               mtrr_captures[1].apic_base = UINT64_C(0x100000800)),
               LAPISID_MTRR_MAP_APIC_NOT_UNCACHEABLE, none);
    MTRR_FAILS(&capability, (mtrr_captures[0].apic_base = UINT64_C(0xd0000900),
               mtrr_captures[1].apic_base = UINT64_C(0xd0000800)),
               LAPISID_MTRR_MAP_APIC_NOT_UNCACHEABLE, none);
    MTRR_FAILS(&capability, (mtrr_captures[0].apic_base = UINT64_C(0xc0900),
               mtrr_captures[1].apic_base = UINT64_C(0xc0800)),
               LAPISID_MTRR_MAP_APIC_NOT_UNCACHEABLE, none);
    /* Order: LPs ascending, and within an LP the order of the reasons. */
    MTRR_FAILS(&capability, (mtrr_captures[0].apic_base |= UINT64_C(1) << 9,
               mtrr_captures[1].mtrr_cap |= UINT64_C(1) << 9),
               LAPISID_MTRR_MAP_APIC_BASE_INVALID, 0);
    MTRR_FAILS(&capability, (mtrr_captures[1].mtrr_cap |= UINT64_C(1) << 9,
               mtrr_captures[1].mtrr_def_type |= UINT64_C(1) << 8),
               LAPISID_MTRR_MAP_CAP_INVALID, 1);
    MTRR_FAILS(&capability, (mtrr_captures[1].mtrr_def_type |= UINT64_C(1) << 8,
               mtrr_captures[1].fixed[0] |= UINT64_C(0x20)),
               LAPISID_MTRR_MAP_DEF_TYPE_INVALID, 1);
    MTRR_FAILS(&capability, (mtrr_captures[1].fixed[0] |= UINT64_C(0x20),
               mtrr_captures[1].variable_base[0] |= UINT64_C(1) << 8),
               LAPISID_MTRR_MAP_FIXED_INVALID, 1);
    MTRR_FAILS(&capability, (mtrr_captures[1].variable_base[0] |= UINT64_C(1) << 8,
               mtrr_captures[1].apic_base |= UINT64_C(1) << 9),
               LAPISID_MTRR_MAP_VARIABLE_INVALID, 1);
    MTRR_FAILS(&capability, (mtrr_captures[1].apic_base |= UINT64_C(1) << 9,
               mtrr_captures[1].variable_base[4] = UINT64_C(0x1),
               mtrr_captures[1].variable_mask[4] = UINT64_C(0x0000ffff80000800)),
               LAPISID_MTRR_MAP_APIC_BASE_INVALID, 1);
    MTRR_FAILS(&capability, (mtrr_captures[1].variable_base[4] = UINT64_C(0x1),
               mtrr_captures[1].variable_mask[4] = UINT64_C(0x0000ffff80000800),
               mtrr_captures[1].apic_base = UINT64_C(0xfee01800)),
               LAPISID_MTRR_MAP_OVERLAP_UNDEFINED, 1);
    MTRR_FAILS(&capability, (mtrr_captures[1].fixed[2] = UINT64_C(0x06),
               mtrr_captures[0].apic_base = UINT64_C(0xc0000900),
               mtrr_captures[1].apic_base = UINT64_C(0xc0000800)),
               LAPISID_MTRR_MAP_NOT_UNIFORM, 1);
    return 0;
}

/* LAPISID_MTRR_MAX_RUNS runs of 4 KBytes from 0, UC and WB in turn, the
 * last to the end, and the APIC page at 0. */
static void mtrr_all_runs(lapisid_mtrr_map *map)
{
    uint32_t i;
    for (i = 0; i < LAPISID_MTRR_MAX_RUNS; ++i) {
        map->runs[i].start = UINT64_C(0x1000) * i;
        map->runs[i].type = (uint8_t)(i % 2u == 0 ? MTRR_UC : MTRR_WB);
    }
    map->run_count = LAPISID_MTRR_MAX_RUNS;
    map->local_apic_base = 0;
}

/* One UC run over the whole width, and the APIC page at 0. */
static void mtrr_one_run(lapisid_mtrr_map *map, uint32_t bits)
{
    memset(map->runs, 0, sizeof(map->runs));
    map->run_count = 1;
    map->local_apic_base = 0;
    map->physical_address_bits = bits;
}

static int test_mtrr_map_check_and_type(void)
{
    lapisid_svm_capability capability;
    uint8_t type = 0x5a;
    uint64_t end = UINT64_C(0x5a5a5a5a);
    uint8_t *inside_end = (uint8_t *)&end;
    REQUIRE(mtrr_fixture(MTRR_TEST_SYSCFG, &capability) == 0);
    REQUIRE(mtrr_build_is(&capability, mtrr_runs_fixture, MTRR_TEST_RUNS,
            MTRR_TEST_APIC, 0) == 0);
    REQUIRE(lapisid_mtrr_map_check((const lapisid_mtrr_map *)0) ==
            LAPISID_STATUS_INVALID_ARGUMENT);
#define MTRR_MAP_IS(change, status) do { \
    memcpy(&mtrr_tamper, &mtrr_test_map, sizeof(mtrr_tamper)); \
    change; \
    REQUIRE(lapisid_mtrr_map_check(&mtrr_tamper) == status); \
} while (0)
    /* Refused: each field build would never write. */
    MTRR_MAP_IS(mtrr_tamper.built = 0, LAPISID_STATUS_INVALID_ARGUMENT);
    MTRR_MAP_IS(mtrr_tamper.built = 2, LAPISID_STATUS_INVALID_ARGUMENT);
    MTRR_MAP_IS(mtrr_tamper.reserved = 1, LAPISID_STATUS_INVALID_ARGUMENT);
    MTRR_MAP_IS(mtrr_tamper.physical_address_bits = 0, LAPISID_STATUS_INVALID_ARGUMENT);
    MTRR_MAP_IS(mtrr_tamper.physical_address_bits = 53, LAPISID_STATUS_INVALID_ARGUMENT);
    MTRR_MAP_IS(mtrr_tamper.physical_address_bits = 34, LAPISID_STATUS_INVALID_ARGUMENT);
    MTRR_MAP_IS(mtrr_tamper.run_count = 0, LAPISID_STATUS_INVALID_ARGUMENT);
    MTRR_MAP_IS(mtrr_tamper.run_count = 11, LAPISID_STATUS_INVALID_ARGUMENT);
    MTRR_MAP_IS(mtrr_tamper.run_count = LAPISID_MTRR_MAX_RUNS + 1u,
                LAPISID_STATUS_INVALID_ARGUMENT);
    MTRR_MAP_IS(mtrr_tamper.logical_processor_count = 0,
                LAPISID_STATUS_INVALID_ARGUMENT);
    MTRR_MAP_IS(mtrr_tamper.logical_processor_count = LAPISID_LP_MAX_COUNT + 1u,
                LAPISID_STATUS_INVALID_ARGUMENT);
    MTRR_MAP_IS(mtrr_tamper.x2apic_mode = 2, LAPISID_STATUS_INVALID_ARGUMENT);
    MTRR_MAP_IS(mtrr_tamper.runs[3].reserved[6] = 1, LAPISID_STATUS_INVALID_ARGUMENT);
    MTRR_MAP_IS(mtrr_tamper.runs[LAPISID_MTRR_MAX_RUNS - 1u].reserved[0] = 1,
                LAPISID_STATUS_INVALID_ARGUMENT);
    MTRR_MAP_IS(mtrr_tamper.runs[20].start = 1, LAPISID_STATUS_INVALID_ARGUMENT);
    MTRR_MAP_IS(mtrr_tamper.runs[20].type = 1, LAPISID_STATUS_INVALID_ARGUMENT);
    MTRR_MAP_IS(mtrr_tamper.runs[2].type = 2, LAPISID_STATUS_INVALID_ARGUMENT);
    MTRR_MAP_IS(mtrr_tamper.runs[2].type = 3, LAPISID_STATUS_INVALID_ARGUMENT);
    MTRR_MAP_IS(mtrr_tamper.runs[2].type = 7, LAPISID_STATUS_INVALID_ARGUMENT);
    MTRR_MAP_IS(mtrr_tamper.runs[0].start = 0x1000, LAPISID_STATUS_INVALID_ARGUMENT);
    MTRR_MAP_IS(mtrr_tamper.runs[5].start = mtrr_tamper.runs[4].start,
                LAPISID_STATUS_INVALID_ARGUMENT);
    MTRR_MAP_IS(mtrr_tamper.runs[5].start = mtrr_tamper.runs[4].start - 0x1000u,
                LAPISID_STATUS_INVALID_ARGUMENT);
    MTRR_MAP_IS(mtrr_tamper.runs[1].type = MTRR_WB, LAPISID_STATUS_INVALID_ARGUMENT);
    MTRR_MAP_IS(mtrr_tamper.local_apic_base += 0x800u,
                LAPISID_STATUS_INVALID_ARGUMENT);
    MTRR_MAP_IS(mtrr_tamper.local_apic_base = MTRR_TEST_LIMIT,
                LAPISID_STATUS_INVALID_ARGUMENT);
    MTRR_MAP_IS(mtrr_tamper.local_apic_base = 0, LAPISID_STATUS_INVALID_ARGUMENT);
    MTRR_MAP_IS(mtrr_tamper.local_apic_base = UINT64_C(0xd0000000),
                LAPISID_STATUS_INVALID_ARGUMENT);
    /* Accepted: other values build could write. */
    MTRR_MAP_IS((void)0, LAPISID_STATUS_OK);
    MTRR_MAP_IS(mtrr_tamper.physical_address_bits = 52, LAPISID_STATUS_OK);
    MTRR_MAP_IS(mtrr_tamper.physical_address_bits = 35, LAPISID_STATUS_OK);
    MTRR_MAP_IS(mtrr_tamper.logical_processor_count = LAPISID_LP_MAX_COUNT,
                LAPISID_STATUS_OK);
    MTRR_MAP_IS(mtrr_tamper.logical_processor_count = 1, LAPISID_STATUS_OK);
    MTRR_MAP_IS(mtrr_tamper.x2apic_mode = 1, LAPISID_STATUS_OK);
    MTRR_MAP_IS(mtrr_tamper.local_apic_base = UINT64_C(0xd8000000),
                LAPISID_STATUS_OK);
    MTRR_MAP_IS(mtrr_tamper.local_apic_base = MTRR_TEST_LIMIT - 0x1000u,
                LAPISID_STATUS_OK);
    MTRR_MAP_IS((mtrr_tamper.run_count = 1, mtrr_tamper.runs[0].type = MTRR_UC,
                 memset(&mtrr_tamper.runs[1], 0,
                        sizeof(mtrr_tamper.runs) - sizeof(mtrr_tamper.runs[0]))),
                LAPISID_STATUS_OK);
    /* Widths 1 and 0 for a map that is otherwise valid at any width; no
     * run, with every entry zero; LAPISID_MTRR_MAX_RUNS runs and one more,
     * every listed run valid. */
    MTRR_MAP_IS(mtrr_one_run(&mtrr_tamper, 1), LAPISID_STATUS_OK);
    MTRR_MAP_IS(mtrr_one_run(&mtrr_tamper, 0), LAPISID_STATUS_INVALID_ARGUMENT);
    MTRR_MAP_IS((mtrr_one_run(&mtrr_tamper, 48), mtrr_tamper.run_count = 0),
                LAPISID_STATUS_INVALID_ARGUMENT);
    MTRR_MAP_IS(mtrr_all_runs(&mtrr_tamper), LAPISID_STATUS_OK);
    MTRR_MAP_IS((mtrr_all_runs(&mtrr_tamper),
                 mtrr_tamper.run_count = LAPISID_MTRR_MAX_RUNS + 1u),
                LAPISID_STATUS_INVALID_ARGUMENT);
#undef MTRR_MAP_IS

    /* The type at an address: the run holding it and its end. */
    REQUIRE(lapisid_mtrr_map_type(&mtrr_test_map, MTRR_TEST_APIC, &type, &end) ==
            LAPISID_STATUS_OK);
    REQUIRE(type == MTRR_UC && end == UINT64_C(0x100000000));
    REQUIRE(lapisid_mtrr_map_type(&mtrr_test_map, UINT64_C(0xcbfff), &type,
            &end) == LAPISID_STATUS_OK);
    REQUIRE(type == MTRR_WP && end == UINT64_C(0xcc000));
    /* Refused, the outputs unchanged: NULL, a refused map, an address at
     * or above 2^48, an output over the map or over the other output. */
    type = 0x5a;
    end = UINT64_C(0x5a5a5a5a);
    REQUIRE(lapisid_mtrr_map_type((const lapisid_mtrr_map *)0, 0, &type, &end) ==
            LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_mtrr_map_type(&mtrr_test_map, 0, (uint8_t *)0, &end) ==
            LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_mtrr_map_type(&mtrr_test_map, 0, &type, (uint64_t *)0) ==
            LAPISID_STATUS_INVALID_ARGUMENT);
    memcpy(&mtrr_tamper, &mtrr_test_map, sizeof(mtrr_tamper));
    mtrr_tamper.built = 0;
    REQUIRE(lapisid_mtrr_map_type(&mtrr_tamper, 0, &type, &end) ==
            LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_mtrr_map_type(&mtrr_test_map, MTRR_TEST_LIMIT, &type, &end) ==
            LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_mtrr_map_type(&mtrr_test_map, ~UINT64_C(0), &type, &end) ==
            LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(type == 0x5a && end == UINT64_C(0x5a5a5a5a));
    memcpy(&mtrr_tamper, &mtrr_test_map, sizeof(mtrr_tamper));
    REQUIRE(lapisid_mtrr_map_type(&mtrr_tamper, 0,
            &mtrr_tamper.runs[LAPISID_MTRR_MAX_RUNS - 1u].reserved[6], &end) ==
            LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_mtrr_map_type(&mtrr_tamper, 0, &type,
            &mtrr_tamper.local_apic_base) == LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(memcmp(&mtrr_tamper, &mtrr_test_map, sizeof(mtrr_tamper)) == 0);
    REQUIRE(lapisid_mtrr_map_type(&mtrr_test_map, 0, inside_end + 7, &end) ==
            LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(type == 0x5a && end == UINT64_C(0x5a5a5a5a));
    /* The last byte below 2^48: the last run, ending at 2^48. */
    REQUIRE(lapisid_mtrr_map_type(&mtrr_test_map, MTRR_TEST_LIMIT - 1u, &type,
            &end) == LAPISID_STATUS_OK);
    REQUIRE(type == MTRR_UC && end == MTRR_TEST_LIMIT);
    return 0;
}

/* Regions build fails with status, writing neither a region nor the count. */
static int mtrr_regions_fail(const lapisid_svm_capability *capability,
    const lapisid_mtrr_map *map, uint64_t pat,
    const lapisid_npt_source_range *sources, uint32_t source_count,
    uint32_t capacity, lapisid_status status)
{
    static unsigned char sentinel[sizeof(npt_regions)];
    uint32_t count = UINT32_C(0x5a5a5a5a);
    memset(npt_regions, 0x5a, sizeof(npt_regions));
    memset(sentinel, 0x5a, sizeof(sentinel));
    REQUIRE(lapisid_npt_regions_build(capability, map, pat, sources,
            source_count, npt_regions, capacity, &count) == status);
    REQUIRE(count == UINT32_C(0x5a5a5a5a));
    REQUIRE(memcmp(npt_regions, sentinel, sizeof(sentinel)) == 0);
    return 0;
}

/* Regions build writes exactly the expected list, leaves the entries after
 * it, and the list passes the check. */
static int mtrr_regions_are(const lapisid_svm_capability *capability,
    const lapisid_mtrr_map *map, uint64_t pat,
    const lapisid_npt_source_range *sources, uint32_t source_count,
    uint32_t capacity, const lapisid_npt_region *expected,
    uint32_t expected_count)
{
    static unsigned char sentinel[sizeof(npt_regions)];
    uint32_t count = 0;
    memset(npt_regions, 0x5a, sizeof(npt_regions));
    memset(sentinel, 0x5a, sizeof(sentinel));
    REQUIRE(lapisid_npt_regions_build(capability, map, pat, sources,
            source_count, npt_regions, capacity, &count) == LAPISID_STATUS_OK);
    REQUIRE(count == expected_count);
    REQUIRE(memcmp(npt_regions, expected,
            sizeof(*expected) * expected_count) == 0);
    REQUIRE(memcmp(&npt_regions[expected_count], sentinel,
            sizeof(npt_regions) - sizeof(*expected) * expected_count) == 0);
    REQUIRE(lapisid_npt_regions_check(capability, map, pat, npt_regions,
            count) == LAPISID_STATUS_OK);
    return 0;
}

/* The fixture's sources with one change fail with status. */
#define MTRR_SOURCES_FAIL(capability, change, status) do { \
    memcpy(mtrr_sources, mtrr_source_list, sizeof(mtrr_source_list)); \
    change; \
    REQUIRE(mtrr_regions_fail(capability, &mtrr_test_map, \
            LAPISID_NPT_HOST_PAT_EXAMPLE, mtrr_sources, MTRR_TEST_SOURCES, \
            MTRR_TEST_REGIONS, status) == 0); \
} while (0)

/* One page of the built space looked up for one access. */
static int mtrr_lookup(uint64_t address, lapisid_memory_access access,
                       lapisid_status status)
{
    uint64_t found = NPT_TEST_SENTINEL;
    REQUIRE(lapisid_npt_space_lookup(&npt_test_space, address, access,
            &found) == status);
    REQUIRE(found == (status == LAPISID_STATUS_OK ? address : NPT_TEST_SENTINEL));
    return 0;
}

static int test_npt_regions_build(void)
{
    static lapisid_npt_region expected[LAPISID_NPT_MAX_REGIONS];
    static struct {
        lapisid_npt_source_range sources[MTRR_TEST_SOURCES];
        lapisid_npt_region regions[MTRR_TEST_REGIONS];
        uint32_t count;
    } after;
    static struct {
        lapisid_npt_region regions[MTRR_TEST_REGIONS];
        lapisid_npt_source_range sources[MTRR_TEST_SOURCES];
    } before_sources;
    static unsigned char map_before[sizeof(lapisid_mtrr_map)];
    lapisid_svm_capability capability;
    lapisid_svm_capability bad;
    lapisid_svm_capability narrow;
    const uint64_t pat = LAPISID_NPT_HOST_PAT_EXAMPLE;
    const lapisid_status invalid = LAPISID_STATUS_INVALID_ARGUMENT;
    const lapisid_status audit = LAPISID_STATUS_AUDIT_REQUIRED;
    const lapisid_status unsupported = LAPISID_STATUS_UNSUPPORTED;
    const lapisid_memory_access read = LAPISID_MEMORY_READ;
    const lapisid_memory_access write = LAPISID_MEMORY_WRITE;
    const lapisid_memory_access execute = LAPISID_MEMORY_EXECUTE;
    uint32_t tables = 0;
    uint32_t count = 0;
    uint32_t i;
    REQUIRE(mtrr_fixture(MTRR_TEST_SYSCFG, &capability) == 0);
    REQUIRE(mtrr_build_is(&capability, mtrr_runs_fixture, MTRR_TEST_RUNS,
            MTRR_TEST_APIC, 0) == 0);
    memcpy(map_before, &mtrr_test_map, sizeof(map_before));
    memcpy(mtrr_sources, mtrr_source_list, sizeof(mtrr_source_list));
    /* The example PAT is valid for the rule: PA0 WB, PA1 WC. */
    REQUIRE((pat & 0xffu) == MTRR_WB && ((pat >> 8) & 0xffu) == MTRR_WC);
    REQUIRE(mtrr_regions_are(&capability, &mtrr_test_map, pat, mtrr_sources,
            MTRR_TEST_SOURCES, MTRR_TEST_REGIONS, mtrr_expected_regions,
            MTRR_TEST_REGIONS) == 0);
    REQUIRE(memcmp(mtrr_sources, mtrr_source_list, sizeof(mtrr_source_list)) == 0);
    REQUIRE(memcmp(&mtrr_test_map, map_before, sizeof(map_before)) == 0);

    /* The list is design B's region input: the space built from it with
     * the ledger is audited and bound, and the local APIC page, the gaps
     * and the ledger's ranges are not present. */
    REQUIRE(npt_ledger_setup(&npt_ledger, npt_records, LAPISID_BACKEND_SVM, 48,
            MTRR_TEST_TABLES) == LAPISID_STATUS_OK);
    npt_pool_setup();
    REQUIRE(lapisid_npt_space_required_tables(&capability, &npt_ledger,
            npt_regions, MTRR_TEST_REGIONS, &tables) == LAPISID_STATUS_OK);
    REQUIRE(tables == MTRR_TEST_TABLES);
    REQUIRE(lapisid_npt_space_build(&capability, &npt_ledger, npt_regions,
            MTRR_TEST_REGIONS, npt_pool, MTRR_TEST_TABLES, &npt_test_space) ==
            LAPISID_STATUS_OK);
    REQUIRE(lapisid_npt_space_audit(&npt_test_space) == LAPISID_STATUS_OK);
    REQUIRE(lapisid_npt_space_check_binding(&npt_test_space, &capability,
            &npt_ledger) == LAPISID_STATUS_OK);
    REQUIRE(mtrr_lookup(MTRR_TEST_APIC, read, audit) == 0);
    REQUIRE(mtrr_lookup(MTRR_TEST_APIC, write, audit) == 0);
    REQUIRE(mtrr_lookup(UINT64_C(0xfedff000), read, LAPISID_STATUS_OK) == 0);
    REQUIRE(mtrr_lookup(UINT64_C(0xfee01000), write, LAPISID_STATUS_OK) == 0);
    REQUIRE(mtrr_lookup(UINT64_C(0xfee01000), execute, audit) == 0);
    REQUIRE(mtrr_lookup(UINT64_C(0x0009e000), execute, LAPISID_STATUS_OK) == 0);
    REQUIRE(mtrr_lookup(UINT64_C(0x0009f000), read, audit) == 0);
    REQUIRE(mtrr_lookup(UINT64_C(0x000bf000), read, audit) == 0);
    REQUIRE(mtrr_lookup(UINT64_C(0x000c0000), execute, LAPISID_STATUS_OK) == 0);
    REQUIRE(mtrr_lookup(UINT64_C(0x000cc000), write, audit) == 0);
    REQUIRE(mtrr_lookup(UINT64_C(0x000ff000), read, LAPISID_STATUS_OK) == 0);
    REQUIRE(mtrr_lookup(UINT64_C(0x00100000), write, LAPISID_STATUS_OK) == 0);
    REQUIRE(mtrr_lookup(NPT_TEST_POOL_PA, read, audit) == 0);
    REQUIRE(mtrr_lookup(UINT64_C(0xc7fff000), execute, LAPISID_STATUS_OK) == 0);
    REQUIRE(mtrr_lookup(UINT64_C(0xc8000000), read, audit) == 0);
    REQUIRE(mtrr_lookup(UINT64_C(0xd0000000), write, LAPISID_STATUS_OK) == 0);
    REQUIRE(mtrr_lookup(UINT64_C(0xd0000000), execute, audit) == 0);
    REQUIRE(mtrr_lookup(UINT64_C(0xdffff000), read, LAPISID_STATUS_OK) == 0);
    REQUIRE(mtrr_lookup(UINT64_C(0xe0000000), read, audit) == 0);
    REQUIRE(mtrr_lookup(UINT64_C(0xfebff000), read, audit) == 0);
    REQUIRE(mtrr_lookup(UINT64_C(0xff000000), read, audit) == 0);
    REQUIRE(mtrr_lookup(UINT64_C(0x100000000), execute, LAPISID_STATUS_OK) == 0);
    REQUIRE(mtrr_lookup(UINT64_C(0x43ffff000), execute, LAPISID_STATUS_OK) == 0);
    REQUIRE(mtrr_lookup(UINT64_C(0x440000000), execute, audit) == 0);
    REQUIRE(mtrr_lookup(UINT64_C(0x44ffff000), write, LAPISID_STATUS_OK) == 0);
    REQUIRE(mtrr_lookup(UINT64_C(0x450000000), read, audit) == 0);

    /* Step 1, NULL arguments. */
    REQUIRE(mtrr_regions_fail((const lapisid_svm_capability *)0, &mtrr_test_map,
            pat, mtrr_sources, MTRR_TEST_SOURCES, MTRR_TEST_REGIONS, invalid) == 0);
    REQUIRE(mtrr_regions_fail(&capability, (const lapisid_mtrr_map *)0, pat,
            mtrr_sources, MTRR_TEST_SOURCES, MTRR_TEST_REGIONS, invalid) == 0);
    REQUIRE(mtrr_regions_fail(&capability, &mtrr_test_map, pat,
            (const lapisid_npt_source_range *)0, MTRR_TEST_SOURCES,
            MTRR_TEST_REGIONS, invalid) == 0);
    count = 7;
    REQUIRE(lapisid_npt_regions_build(&capability, &mtrr_test_map, pat,
            mtrr_sources, MTRR_TEST_SOURCES, (lapisid_npt_region *)0,
            MTRR_TEST_REGIONS, &count) == invalid && count == 7);
    memset(npt_regions, 0x5a, sizeof(npt_regions));
    REQUIRE(lapisid_npt_regions_build(&capability, &mtrr_test_map, pat,
            mtrr_sources, MTRR_TEST_SOURCES, npt_regions, MTRR_TEST_REGIONS,
            (uint32_t *)0) == invalid);
    REQUIRE(npt_regions[0].base == UINT64_C(0x5a5a5a5a5a5a5a5a));
    /* Step 2, the capability, before the map. The mapping width is 0 for a
     * capability the check refuses, NULL included. */
    memcpy(&bad, &capability, sizeof(bad));
    bad.logical_processor_count = 0;
    REQUIRE(lapisid_npt_space_address_bits(&capability) == 48 &&
            lapisid_npt_space_address_bits(&bad) == 0 &&
            lapisid_npt_space_address_bits(
                (const lapisid_svm_capability *)0) == 0);
    REQUIRE(mtrr_regions_fail(&bad, &mtrr_test_map, pat, mtrr_sources,
            MTRR_TEST_SOURCES, MTRR_TEST_REGIONS, unsupported) == 0);
    memcpy(&mtrr_tamper, &mtrr_test_map, sizeof(mtrr_tamper));
    mtrr_tamper.built = 0;
    REQUIRE(mtrr_regions_fail(&bad, &mtrr_tamper, pat, mtrr_sources,
            MTRR_TEST_SOURCES, MTRR_TEST_REGIONS, unsupported) == 0);
    /* Step 3, the map: valid, then the capability's width and LP count. */
    REQUIRE(mtrr_regions_fail(&capability, &mtrr_tamper, pat, mtrr_sources,
            MTRR_TEST_SOURCES, MTRR_TEST_REGIONS, invalid) == 0);
    memcpy(&mtrr_tamper, &mtrr_test_map, sizeof(mtrr_tamper));
    mtrr_tamper.physical_address_bits = 47;
    REQUIRE(lapisid_mtrr_map_check(&mtrr_tamper) == LAPISID_STATUS_OK);
    REQUIRE(mtrr_regions_fail(&capability, &mtrr_tamper, pat, mtrr_sources,
            MTRR_TEST_SOURCES, MTRR_TEST_REGIONS, audit) == 0);
    REQUIRE(mtrr_regions_fail(&capability, &mtrr_tamper, 0, mtrr_sources,
            MTRR_TEST_SOURCES, MTRR_TEST_REGIONS, audit) == 0);
    mtrr_tamper.physical_address_bits = 52;
    REQUIRE(mtrr_regions_fail(&capability, &mtrr_tamper, pat, mtrr_sources,
            MTRR_TEST_SOURCES, MTRR_TEST_REGIONS, audit) == 0);
    memcpy(&mtrr_tamper, &mtrr_test_map, sizeof(mtrr_tamper));
    mtrr_tamper.logical_processor_count = 3;
    REQUIRE(mtrr_regions_fail(&capability, &mtrr_tamper, pat, mtrr_sources,
            MTRR_TEST_SOURCES, MTRR_TEST_REGIONS, audit) == 0);
    mtrr_tamper.logical_processor_count = 1;
    REQUIRE(mtrr_regions_fail(&capability, &mtrr_tamper, pat, mtrr_sources,
            MTRR_TEST_SOURCES, MTRR_TEST_REGIONS, audit) == 0);
    /* Step 4, the host PAT: PAT types only, bits 7:3 of each field clear,
     * PA0 WB. */
    REQUIRE(mtrr_regions_fail(&capability, &mtrr_test_map,
            UINT64_C(0x0007040600070100), mtrr_sources, MTRR_TEST_SOURCES,
            MTRR_TEST_REGIONS, invalid) == 0);
    REQUIRE(mtrr_regions_fail(&capability, &mtrr_test_map,
            UINT64_C(0x0007040600070107), mtrr_sources, MTRR_TEST_SOURCES,
            MTRR_TEST_REGIONS, invalid) == 0);
    REQUIRE(mtrr_regions_fail(&capability, &mtrr_test_map,
            UINT64_C(0x0007040600070206), mtrr_sources, MTRR_TEST_SOURCES,
            MTRR_TEST_REGIONS, invalid) == 0);
    REQUIRE(mtrr_regions_fail(&capability, &mtrr_test_map,
            UINT64_C(0x0007040600070306), mtrr_sources, MTRR_TEST_SOURCES,
            MTRR_TEST_REGIONS, invalid) == 0);
    REQUIRE(mtrr_regions_fail(&capability, &mtrr_test_map,
            UINT64_C(0x00070c0600070106), mtrr_sources, MTRR_TEST_SOURCES,
            MTRR_TEST_REGIONS, invalid) == 0);
    REQUIRE(mtrr_regions_fail(&capability, &mtrr_test_map,
            UINT64_C(0x0807040600070106), mtrr_sources, MTRR_TEST_SOURCES,
            MTRR_TEST_REGIONS, invalid) == 0);
    REQUIRE(mtrr_regions_fail(&capability, &mtrr_test_map,
            UINT64_C(0x8007040600070106), mtrr_sources, MTRR_TEST_SOURCES,
            MTRR_TEST_REGIONS, invalid) == 0);
    /* Step 5, the sources. */
    REQUIRE(mtrr_regions_fail(&capability, &mtrr_test_map, pat, mtrr_sources, 0,
            MTRR_TEST_REGIONS, invalid) == 0);
    /* An unaligned base alone: the size shrinks by a page, so the source
     * still ends below the next one and only the alignment rule fails. */
    MTRR_SOURCES_FAIL(&capability, (mtrr_sources[1].base += 0x800u,
                      mtrr_sources[1].size -= 0x1000u), invalid);
    MTRR_SOURCES_FAIL(&capability, mtrr_sources[1].size = 0, invalid);
    MTRR_SOURCES_FAIL(&capability, mtrr_sources[1].size = 0x1800u, invalid);
    MTRR_SOURCES_FAIL(&capability, mtrr_sources[2].base = UINT64_C(0xff000),
                      invalid);
    MTRR_SOURCES_FAIL(&capability, mtrr_sources[1].base = 0, invalid);
    MTRR_SOURCES_FAIL(&capability, (mtrr_sources[7].base = MTRR_TEST_LIMIT -
                      0x1000u, mtrr_sources[7].size = 0x2000u), invalid);
    MTRR_SOURCES_FAIL(&capability, mtrr_sources[7].size = ~UINT64_C(0xfff),
                      invalid);
    MTRR_SOURCES_FAIL(&capability, (mtrr_sources[7].base = MTRR_TEST_LIMIT,
                      mtrr_sources[7].size = 0x1000u), invalid);
    MTRR_SOURCES_FAIL(&capability, (mtrr_sources[7].base = MTRR_TEST_LIMIT +
                      0x1000u, mtrr_sources[7].size = 0x1000u), invalid);
    MTRR_SOURCES_FAIL(&capability, mtrr_sources[7].permissions = 0, invalid);
    MTRR_SOURCES_FAIL(&capability, mtrr_sources[7].permissions = 2, invalid);
    MTRR_SOURCES_FAIL(&capability, mtrr_sources[7].permissions = 4, invalid);
    MTRR_SOURCES_FAIL(&capability, mtrr_sources[7].permissions = 6, invalid);
    MTRR_SOURCES_FAIL(&capability, mtrr_sources[7].permissions = 0x0b, invalid);
    MTRR_SOURCES_FAIL(&capability, mtrr_sources[7].permissions = 0xff, invalid);
    MTRR_SOURCES_FAIL(&capability,
                      mtrr_sources[7].writable_executable_audited = 2, invalid);
    MTRR_SOURCES_FAIL(&capability,
                      mtrr_sources[0].writable_executable_audited = 0, invalid);
    MTRR_SOURCES_FAIL(&capability, mtrr_sources[7].reserved[0] = 1, invalid);
    MTRR_SOURCES_FAIL(&capability, mtrr_sources[7].reserved[5] = 0x80, invalid);
    for (i = 0; i <= LAPISID_NPT_MAX_REGIONS; ++i) {
        memset(&mtrr_sources[i], 0, sizeof(mtrr_sources[i]));
        mtrr_sources[i].base = UINT64_C(0x100000000) + UINT64_C(0x2000) * i;
        mtrr_sources[i].size = 0x1000u;
        mtrr_sources[i].permissions = 1;
    }
    REQUIRE(mtrr_regions_fail(&capability, &mtrr_test_map, pat, mtrr_sources,
            LAPISID_NPT_MAX_REGIONS + 1u, LAPISID_NPT_MAX_REGIONS + 1u,
            invalid) == 0);
    /* The local APIC page alone would leave no region; with more, or with
     * a neighbouring page, it is only cut out. */
    memset(mtrr_sources, 0, sizeof(mtrr_sources[0]) * 2u);
    mtrr_sources[0].base = MTRR_TEST_APIC;
    mtrr_sources[0].size = 0x1000u;
    mtrr_sources[0].permissions = 3;
    REQUIRE(mtrr_regions_fail(&capability, &mtrr_test_map, pat, mtrr_sources, 1,
            MTRR_TEST_REGIONS, invalid) == 0);
    memcpy(&mtrr_sources[1], &mtrr_sources[0], sizeof(mtrr_sources[0]));
    mtrr_sources[1].base = MTRR_TEST_APIC + 0x1000u;
    memcpy(&expected[0], &mtrr_expected_regions[8], sizeof(expected[0]));
    expected[0].size = 0x1000u;
    REQUIRE(mtrr_regions_are(&capability, &mtrr_test_map, pat, mtrr_sources, 2,
            MTRR_TEST_REGIONS, expected, 1) == 0);
    mtrr_sources[0].size = 0x2000u;
    REQUIRE(mtrr_regions_are(&capability, &mtrr_test_map, pat, mtrr_sources, 1,
            MTRR_TEST_REGIONS, expected, 1) == 0);
    mtrr_sources[0].base = MTRR_TEST_APIC - 0x1000u;
    memcpy(&expected[0], &mtrr_expected_regions[7], sizeof(expected[0]));
    expected[0].base = MTRR_TEST_APIC - 0x1000u;
    expected[0].size = 0x1000u;
    REQUIRE(mtrr_regions_are(&capability, &mtrr_test_map, pat, mtrr_sources, 1,
            MTRR_TEST_REGIONS, expected, 1) == 0);
    /* Accepted: adjacent sources, a source ending at 2^48, the audit flag
     * without WRITE|EXECUTE. Adjacent sources of different permissions
     * stay apart, and the one from 0 to C0000h is cut at its WB/UC run. */
    memcpy(mtrr_sources, mtrr_source_list, sizeof(mtrr_source_list));
    memcpy(expected, mtrr_expected_regions, sizeof(mtrr_expected_regions));
    mtrr_sources[0].size = UINT64_C(0xc0000);
    memmove(&expected[2], &expected[1],
            sizeof(expected[0]) * (MTRR_TEST_REGIONS - 1u));
    expected[0].size = UINT64_C(0xa0000);
    memcpy(&expected[1], &expected[0], sizeof(expected[0]));
    expected[1].base = UINT64_C(0xa0000);
    expected[1].size = UINT64_C(0x20000);
    REQUIRE(mtrr_regions_are(&capability, &mtrr_test_map, pat, mtrr_sources,
            MTRR_TEST_SOURCES, MTRR_TEST_REGIONS + 1u, expected,
            MTRR_TEST_REGIONS + 1u) == 0);
    memcpy(mtrr_sources, mtrr_source_list, sizeof(mtrr_source_list));
    memcpy(expected, mtrr_expected_regions, sizeof(mtrr_expected_regions));
    mtrr_sources[7].base = MTRR_TEST_LIMIT - 0x1000u;
    mtrr_sources[7].size = 0x1000u;
    mtrr_sources[7].writable_executable_audited = 1;
    expected[10].base = MTRR_TEST_LIMIT - 0x1000u;
    expected[10].size = 0x1000u;
    expected[10].writable_executable_audited = 1;
    REQUIRE(mtrr_regions_are(&capability, &mtrr_test_map, pat, mtrr_sources,
            MTRR_TEST_SOURCES, MTRR_TEST_REGIONS, expected,
            MTRR_TEST_REGIONS) == 0);
    /* Neighbouring pieces of one MTRR type stay apart when the permissions
     * or the audit flags of their sources differ: the two RAM sources below
     * 3.125 GBytes with RWX and RW (both audited), then RW unaudited and RW
     * audited. */
    memcpy(mtrr_sources, mtrr_source_list, sizeof(mtrr_source_list));
    memcpy(expected, mtrr_expected_regions, sizeof(mtrr_expected_regions));
    memmove(&expected[5], &expected[4],
            sizeof(expected[0]) * (MTRR_TEST_REGIONS - 4u));
    expected[4].size = UINT64_C(0xbff00000);
    expected[5].base = UINT64_C(0xc0000000);
    expected[5].size = UINT64_C(0x8000000);
    mtrr_sources[3].permissions = 3;
    expected[5].permissions = 3;
    REQUIRE(mtrr_regions_are(&capability, &mtrr_test_map, pat, mtrr_sources,
            MTRR_TEST_SOURCES, MTRR_TEST_REGIONS + 1u, expected,
            MTRR_TEST_REGIONS + 1u) == 0);
    mtrr_sources[2].permissions = 3;
    mtrr_sources[2].writable_executable_audited = 0;
    expected[4].permissions = 3;
    expected[4].writable_executable_audited = 0;
    REQUIRE(mtrr_regions_are(&capability, &mtrr_test_map, pat, mtrr_sources,
            MTRR_TEST_SOURCES, MTRR_TEST_REGIONS + 1u, expected,
            MTRR_TEST_REGIONS + 1u) == 0);
    /* Step 6, an output over an input or over the other output: refused,
     * nothing written. Next to them, accepted; regions_capacity entries
     * count, not only those written. */
    memcpy(mtrr_sources, mtrr_source_list, sizeof(mtrr_source_list));
    memcpy(&mtrr_alias.capability, &capability, sizeof(capability));
    count = 7;
    REQUIRE(lapisid_npt_regions_build(&mtrr_alias.capability, &mtrr_test_map,
            pat, mtrr_sources, MTRR_TEST_SOURCES, mtrr_alias.regions, 16,
            &count) == invalid && count == 7);
    REQUIRE(memcmp(&mtrr_alias.capability, &capability, sizeof(capability)) == 0);
    memcpy(&mtrr_alias.map, &mtrr_test_map, sizeof(mtrr_test_map));
    REQUIRE(lapisid_npt_regions_build(&capability, &mtrr_alias.map, pat,
            mtrr_sources, MTRR_TEST_SOURCES, mtrr_alias.regions, 16, &count) ==
            invalid && count == 7);
    REQUIRE(memcmp(&mtrr_alias.map, &mtrr_test_map, sizeof(mtrr_test_map)) == 0);
    memcpy(mtrr_alias.sources, mtrr_source_list, sizeof(mtrr_source_list));
    REQUIRE(lapisid_npt_regions_build(&capability, &mtrr_test_map, pat,
            mtrr_alias.sources, MTRR_TEST_SOURCES, mtrr_alias.regions, 16,
            &count) == invalid && count == 7);
    REQUIRE(memcmp(mtrr_alias.sources, mtrr_source_list,
            sizeof(mtrr_source_list)) == 0);
    memset(&mtrr_alias.map, 0x5a, sizeof(mtrr_alias.map));
    REQUIRE(lapisid_npt_regions_build(&capability, &mtrr_test_map, pat,
            mtrr_sources, MTRR_TEST_SOURCES, mtrr_alias.regions, 16,
            &mtrr_alias.count) == invalid);
    REQUIRE(mtrr_alias.regions[0].base == UINT64_C(0x5a5a5a5a5a5a5a5a) &&
            mtrr_alias.regions[0].size == UINT64_C(0x5a5a5a5a5a5a5a5a));
    memcpy(&mtrr_alias.capability, &capability, sizeof(capability));
    memset(npt_regions, 0x5a, sizeof(npt_regions));
    REQUIRE(lapisid_npt_regions_build(&mtrr_alias.capability, &mtrr_test_map,
            pat, mtrr_sources, MTRR_TEST_SOURCES, npt_regions, 16,
            &mtrr_alias.count) == invalid);
    REQUIRE(memcmp(&mtrr_alias.capability, &capability, sizeof(capability)) == 0);
    memcpy(&mtrr_alias.map, &mtrr_test_map, sizeof(mtrr_test_map));
    REQUIRE(lapisid_npt_regions_build(&capability, &mtrr_alias.map, pat,
            mtrr_sources, MTRR_TEST_SOURCES, npt_regions, 16,
            &mtrr_alias.count) == invalid);
    REQUIRE(memcmp(&mtrr_alias.map, &mtrr_test_map, sizeof(mtrr_test_map)) == 0);
    memcpy(mtrr_alias.sources, mtrr_source_list, sizeof(mtrr_source_list));
    REQUIRE(lapisid_npt_regions_build(&capability, &mtrr_test_map, pat,
            mtrr_alias.sources, MTRR_TEST_SOURCES, npt_regions, 16,
            &mtrr_alias.count) == invalid);
    REQUIRE(memcmp(mtrr_alias.sources, mtrr_source_list,
            sizeof(mtrr_source_list)) == 0);
    REQUIRE(npt_regions[0].base == UINT64_C(0x5a5a5a5a5a5a5a5a));
    memcpy(after.sources, mtrr_source_list, sizeof(after.sources));
    REQUIRE(lapisid_npt_regions_build(&capability, &mtrr_test_map, pat,
            after.sources, MTRR_TEST_SOURCES, after.regions, MTRR_TEST_REGIONS,
            &after.count) == LAPISID_STATUS_OK);
    REQUIRE(after.count == MTRR_TEST_REGIONS &&
            memcmp(after.regions, mtrr_expected_regions,
                   sizeof(after.regions)) == 0);
    memcpy(before_sources.sources, mtrr_source_list,
           sizeof(before_sources.sources));
    REQUIRE(lapisid_npt_regions_build(&capability, &mtrr_test_map, pat,
            before_sources.sources, MTRR_TEST_SOURCES, before_sources.regions,
            MTRR_TEST_REGIONS, &count) == LAPISID_STATUS_OK);
    REQUIRE(count == MTRR_TEST_REGIONS);
    count = 7;
    REQUIRE(lapisid_npt_regions_build(&capability, &mtrr_test_map, pat,
            before_sources.sources, MTRR_TEST_SOURCES, before_sources.regions,
            MTRR_TEST_REGIONS + 1u, &count) == invalid && count == 7);
    /* Step 7, a WC piece without a WC field in the host PAT; the lowest WC
     * field otherwise. After the sources. */
    REQUIRE(mtrr_regions_fail(&capability, &mtrr_test_map,
            UINT64_C(0x0007040600070406), mtrr_sources, MTRR_TEST_SOURCES,
            MTRR_TEST_REGIONS, audit) == 0);
    MTRR_SOURCES_FAIL(&capability, mtrr_sources[1].size = 0, invalid);
    memcpy(mtrr_sources, mtrr_source_list, sizeof(mtrr_source_list));
    mtrr_sources[1].size = 0;
    REQUIRE(mtrr_regions_fail(&capability, &mtrr_test_map,
            UINT64_C(0x0007040600070406), mtrr_sources, MTRR_TEST_SOURCES,
            MTRR_TEST_REGIONS, invalid) == 0);
    memcpy(mtrr_sources, mtrr_source_list, sizeof(mtrr_source_list));
    memcpy(expected, mtrr_expected_regions, sizeof(mtrr_expected_regions));
    expected[5].pat_index = 7;
    REQUIRE(mtrr_regions_are(&capability, &mtrr_test_map,
            UINT64_C(0x0107040600070406), mtrr_sources, MTRR_TEST_SOURCES,
            MTRR_TEST_REGIONS, expected, MTRR_TEST_REGIONS) == 0);
    expected[5].pat_index = 3;
    REQUIRE(mtrr_regions_are(&capability, &mtrr_test_map,
            UINT64_C(0x0001040601070406), mtrr_sources, MTRR_TEST_SOURCES,
            MTRR_TEST_REGIONS, expected, MTRR_TEST_REGIONS) == 0);
    /* Without the frame buffer no WC field is needed. */
    memmove(&mtrr_sources[4], &mtrr_sources[5],
            sizeof(mtrr_sources[0]) * (MTRR_TEST_SOURCES - 5u));
    memcpy(expected, mtrr_expected_regions, sizeof(mtrr_expected_regions));
    memmove(&expected[5], &expected[7],
            sizeof(expected[0]) * (MTRR_TEST_REGIONS - 7u));
    REQUIRE(mtrr_regions_are(&capability, &mtrr_test_map,
            UINT64_C(0x0007040600070406), mtrr_sources, MTRR_TEST_SOURCES - 1u,
            MTRR_TEST_REGIONS - 2u, expected, MTRR_TEST_REGIONS - 2u) == 0);
    /* Step 8, more regions than the capacity, after step 7. */
    memcpy(mtrr_sources, mtrr_source_list, sizeof(mtrr_source_list));
    REQUIRE(mtrr_regions_fail(&capability, &mtrr_test_map, pat, mtrr_sources,
            MTRR_TEST_SOURCES, MTRR_TEST_REGIONS - 1u, unsupported) == 0);
    REQUIRE(mtrr_regions_fail(&capability, &mtrr_test_map, pat, mtrr_sources,
            MTRR_TEST_SOURCES, 0, unsupported) == 0);
    REQUIRE(mtrr_regions_fail(&capability, &mtrr_test_map,
            UINT64_C(0x0007040600070406), mtrr_sources, MTRR_TEST_SOURCES,
            MTRR_TEST_REGIONS - 1u, audit) == 0);
    /* 1024 sources give 1024 regions; the APIC page in one of them would
     * make 1025, beyond LAPISID_NPT_MAX_REGIONS whatever the capacity. */
    for (i = 0; i < LAPISID_NPT_MAX_REGIONS; ++i) {
        memset(&mtrr_sources[i], 0, sizeof(mtrr_sources[i]));
        mtrr_sources[i].base = UINT64_C(0x100000000) + UINT64_C(0x2000) * i;
        mtrr_sources[i].size = 0x1000u;
        mtrr_sources[i].permissions = 1;
        memset(&expected[i], 0, sizeof(expected[i]));
        expected[i].base = mtrr_sources[i].base;
        expected[i].size = 0x1000u;
        expected[i].permissions = 1;
    }
    REQUIRE(mtrr_regions_are(&capability, &mtrr_test_map, pat, mtrr_sources,
            LAPISID_NPT_MAX_REGIONS, LAPISID_NPT_MAX_REGIONS, expected,
            LAPISID_NPT_MAX_REGIONS) == 0);
    mtrr_sources[0].base = MTRR_TEST_APIC - 0x1000u;
    mtrr_sources[0].size = 0x3000u;
    REQUIRE(mtrr_regions_fail(&capability, &mtrr_test_map, pat, mtrr_sources,
            LAPISID_NPT_MAX_REGIONS, LAPISID_NPT_MAX_REGIONS + 1u,
            unsupported) == 0);

    /* Sources end at or below 2^lapisid_npt_space_address_bits, not
     * 2^physical width: with a guest width of 40 the map, built for 48
     * physical bits, still belongs to the capability, and the last page
     * below 2^40 is the highest a source can reach. The gate's captures
     * change here, so this comes last. */
    REQUIRE(npt_gate_capability(2, UINT32_C(0x00283030), MTRR_TEST_SYSCFG,
            &narrow) == 0);
    REQUIRE(narrow.physical_address_bits == 48 &&
            narrow.guest_physical_address_bits == 40 &&
            lapisid_npt_space_address_bits(&narrow) == 40);
    memcpy(mtrr_sources, mtrr_source_list, sizeof(mtrr_source_list));
    memcpy(expected, mtrr_expected_regions, sizeof(mtrr_expected_regions));
    mtrr_sources[7].base = (UINT64_C(1) << 40) - 0x1000u;
    mtrr_sources[7].size = 0x1000u;
    expected[10].base = mtrr_sources[7].base;
    expected[10].size = 0x1000u;
    REQUIRE(mtrr_regions_are(&narrow, &mtrr_test_map, pat, mtrr_sources,
            MTRR_TEST_SOURCES, MTRR_TEST_REGIONS, expected,
            MTRR_TEST_REGIONS) == 0);
    mtrr_sources[7].size = 0x2000u;
    REQUIRE(mtrr_regions_fail(&narrow, &mtrr_test_map, pat, mtrr_sources,
            MTRR_TEST_SOURCES, MTRR_TEST_REGIONS, invalid) == 0);
    mtrr_sources[7].base = UINT64_C(1) << 40;
    mtrr_sources[7].size = 0x1000u;
    REQUIRE(mtrr_regions_fail(&narrow, &mtrr_test_map, pat, mtrr_sources,
            MTRR_TEST_SOURCES, MTRR_TEST_REGIONS, invalid) == 0);
    REQUIRE(lapisid_npt_regions_check(&narrow, &mtrr_test_map, pat, expected,
            MTRR_TEST_REGIONS) == LAPISID_STATUS_OK);
    expected[10].base = UINT64_C(1) << 40;
    REQUIRE(lapisid_npt_regions_check(&narrow, &mtrr_test_map, pat, expected,
            MTRR_TEST_REGIONS) == invalid);
    return 0;
}

static int test_npt_regions_check(void)
{
    lapisid_svm_capability capability;
    lapisid_svm_capability bad;
    const uint64_t pat = LAPISID_NPT_HOST_PAT_EXAMPLE;
    const lapisid_status invalid = LAPISID_STATUS_INVALID_ARGUMENT;
    const lapisid_status audit = LAPISID_STATUS_AUDIT_REQUIRED;
    uint32_t i;
    REQUIRE(mtrr_fixture(MTRR_TEST_SYSCFG, &capability) == 0);
    REQUIRE(mtrr_build_is(&capability, mtrr_runs_fixture, MTRR_TEST_RUNS,
            MTRR_TEST_APIC, 0) == 0);
#define MTRR_CHECK_IS(change, count, status) do { \
    memcpy(mtrr_check_regions, mtrr_expected_regions, \
           sizeof(mtrr_expected_regions)); \
    change; \
    REQUIRE(lapisid_npt_regions_check(&capability, &mtrr_test_map, pat, \
            mtrr_check_regions, count) == status); \
} while (0)
    MTRR_CHECK_IS((void)0, MTRR_TEST_REGIONS, LAPISID_STATUS_OK);
    /* Steps 1 to 4 of build. */
    REQUIRE(lapisid_npt_regions_check((const lapisid_svm_capability *)0,
            &mtrr_test_map, pat, mtrr_expected_regions, MTRR_TEST_REGIONS) ==
            invalid);
    REQUIRE(lapisid_npt_regions_check(&capability, (const lapisid_mtrr_map *)0,
            pat, mtrr_expected_regions, MTRR_TEST_REGIONS) == invalid);
    REQUIRE(lapisid_npt_regions_check(&capability, &mtrr_test_map, pat,
            (const lapisid_npt_region *)0, MTRR_TEST_REGIONS) == invalid);
    memcpy(&bad, &capability, sizeof(bad));
    bad.logical_processor_count = 0;
    REQUIRE(lapisid_npt_regions_check(&bad, &mtrr_test_map, pat,
            mtrr_expected_regions, MTRR_TEST_REGIONS) ==
            LAPISID_STATUS_UNSUPPORTED);
    memcpy(&mtrr_tamper, &mtrr_test_map, sizeof(mtrr_tamper));
    mtrr_tamper.built = 0;
    REQUIRE(lapisid_npt_regions_check(&capability, &mtrr_tamper, pat,
            mtrr_expected_regions, MTRR_TEST_REGIONS) == invalid);
    mtrr_tamper.built = 1;
    mtrr_tamper.physical_address_bits = 47;
    REQUIRE(lapisid_npt_regions_check(&capability, &mtrr_tamper, pat,
            mtrr_expected_regions, MTRR_TEST_REGIONS) == audit);
    REQUIRE(lapisid_npt_regions_check(&capability, &mtrr_test_map,
            UINT64_C(0x0007040600070100), mtrr_expected_regions,
            MTRR_TEST_REGIONS) == invalid);
    /* The regions under the space's rules. */
    MTRR_CHECK_IS((void)0, 0, invalid);
    /* An unaligned base alone, ending below the next region. */
    MTRR_CHECK_IS((mtrr_check_regions[3].base += 0x800u,
                   mtrr_check_regions[3].size -= 0x1000u),
                  MTRR_TEST_REGIONS, invalid);
    MTRR_CHECK_IS(mtrr_check_regions[3].pat_index = 8, MTRR_TEST_REGIONS, invalid);
    MTRR_CHECK_IS(mtrr_check_regions[0].writable_executable_audited = 0,
                  MTRR_TEST_REGIONS, invalid);
    MTRR_CHECK_IS(mtrr_check_regions[4].base = UINT64_C(0xf8000),
                  MTRR_TEST_REGIONS, invalid);
    /* A region holding the local APIC page: the two around it joined, or
     * the page itself. */
    MTRR_CHECK_IS((mtrr_check_regions[7].size = UINT64_C(0x400000),
                   memmove(&mtrr_check_regions[8], &mtrr_check_regions[9],
                           sizeof(mtrr_check_regions[0]) * 2u)),
                  MTRR_TEST_REGIONS - 1u, audit);
    MTRR_CHECK_IS((memmove(&mtrr_check_regions[9], &mtrr_check_regions[8],
                           sizeof(mtrr_check_regions[0]) * 3u),
                   mtrr_check_regions[8].base = MTRR_TEST_APIC,
                   mtrr_check_regions[8].size = 0x1000u),
                  MTRR_TEST_REGIONS + 1u, audit);
    /* A region spanning two MTRR types: WC and UC, WB and UC, UC and WP. */
    MTRR_CHECK_IS((mtrr_check_regions[5].size = UINT64_C(0x10000000),
                   memmove(&mtrr_check_regions[6], &mtrr_check_regions[7],
                           sizeof(mtrr_check_regions[0]) * 4u)),
                  MTRR_TEST_REGIONS - 1u, audit);
    MTRR_CHECK_IS(mtrr_check_regions[0].size = UINT64_C(0xa1000),
                  MTRR_TEST_REGIONS, audit);
    MTRR_CHECK_IS((mtrr_check_regions[2].size = UINT64_C(0x23000),
                   mtrr_check_regions[3].base = UINT64_C(0xef000),
                   mtrr_check_regions[3].size = UINT64_C(0x11000)),
                  MTRR_TEST_REGIONS, audit);
    /* A PAT index other than the rule's, even one naming the same type
     * (PA4 is WB in the example). */
    MTRR_CHECK_IS(mtrr_check_regions[5].pat_index = 0, MTRR_TEST_REGIONS, audit);
    MTRR_CHECK_IS(mtrr_check_regions[6].pat_index = 1, MTRR_TEST_REGIONS, audit);
    MTRR_CHECK_IS(mtrr_check_regions[0].pat_index = 4, MTRR_TEST_REGIONS, audit);
    MTRR_CHECK_IS(mtrr_check_regions[10].pat_index = 3, MTRR_TEST_REGIONS, audit);
    /* Not proven: which ranges the guest may reach, and that neighbours
     * were joined. A split of a region, or a region left out, passes. */
    MTRR_CHECK_IS((memmove(&mtrr_check_regions[5], &mtrr_check_regions[4],
                           sizeof(mtrr_check_regions[0]) * 7u),
                   mtrr_check_regions[4].size = UINT64_C(0x3ff00000),
                   mtrr_check_regions[5].base = UINT64_C(0x40000000),
                   mtrr_check_regions[5].size = UINT64_C(0x88000000)),
                  MTRR_TEST_REGIONS + 1u, LAPISID_STATUS_OK);
    MTRR_CHECK_IS((void)0, MTRR_TEST_REGIONS - 1u, LAPISID_STATUS_OK);
#undef MTRR_CHECK_IS
    /* At most LAPISID_NPT_MAX_REGIONS regions. */
    for (i = 0; i <= LAPISID_NPT_MAX_REGIONS; ++i) {
        memset(&npt_regions[i], 0, sizeof(npt_regions[i]));
        npt_regions[i].base = UINT64_C(0x100000000) + UINT64_C(0x2000) * i;
        npt_regions[i].size = 0x1000u;
        npt_regions[i].permissions = 1;
    }
    REQUIRE(lapisid_npt_regions_check(&capability, &mtrr_test_map, pat,
            npt_regions, LAPISID_NPT_MAX_REGIONS) == LAPISID_STATUS_OK);
    REQUIRE(lapisid_npt_regions_check(&capability, &mtrr_test_map, pat,
            npt_regions, LAPISID_NPT_MAX_REGIONS + 1u) == invalid);
    return 0;
}

/* The MTRR fixture's zones: DRAM below 3.25 GBytes and from 4 to 17
 * GBytes, memory-mapped I/O elsewhere. */
#define ZONES_TEST_TOP_MEM UINT64_C(0x0d0000000)
#define ZONES_TEST_TOP_MEM2 UINT64_C(0x440000000)
#define ZONES_4G UINT64_C(0x100000000)
#define ZONES_8M UINT64_C(0x800000)
#define ZONES_SYSCFG_NO_TOM2 (MTRR_TEST_SYSCFG & \
    ~(LAPISID_SYSCFG_MTRR_TOM2_EN | LAPISID_SYSCFG_TOM2_FORCE_MEM_TYPE_WB))

static lapisid_memory_zones zones_test;

/* One storage, so that an output can be placed over an input, or 8 bytes
 * below one (shifted). */
static union {
    lapisid_svm_capability capability;
    lapisid_svm_lp_capture svm[2];
    lapisid_mtrr_lp_capture mtrr[2];
    lapisid_memory_zones zones;
    lapisid_memory_zones_report report;
    uint64_t words[8];
    struct {
        uint64_t below;
        lapisid_mtrr_lp_capture mtrr[2];
    } shifted;
} zones_alias;
static unsigned char zones_alias_before[sizeof(zones_alias)];

/* The MTRR fixture on both LPs, SYSCFG MTRR_TEST_SYSCFG on both. */
static void zones_reset(void)
{
    mtrr_reset();
    svm_captures[0].syscfg = MTRR_TEST_SYSCFG;
    svm_captures[1].syscfg = MTRR_TEST_SYSCFG;
}

/* Both LPs' TOP_MEM and TOP_MEM2. */
static void zones_tops(uint64_t top_mem, uint64_t top_mem2)
{
    mtrr_captures[0].top_mem = top_mem;
    mtrr_captures[1].top_mem = top_mem;
    mtrr_captures[0].top_mem2 = top_mem2;
    mtrr_captures[1].top_mem2 = top_mem2;
}

/* Build succeeds with the OK report and writes exactly these zones, which
 * pass lapisid_memory_zones_check. */
static int zones_build_is(const lapisid_svm_capability *capability,
                          uint64_t low_end, uint64_t high_end, uint32_t width)
{
    lapisid_memory_zones expected;
    lapisid_memory_zones_report report;
    memset(&expected, 0, sizeof(expected));
    expected.dram_low_end = low_end;
    expected.dram_high_end = high_end;
    expected.physical_address_bits = width;
    expected.logical_processor_count = 2;
    expected.built = 1;
    memset(&zones_test, 0xa5, sizeof(zones_test));
    report.reason = (lapisid_memory_zones_reason)99;
    report.logical_processor_index = 0;
    REQUIRE(lapisid_memory_zones_build(capability, svm_captures, mtrr_captures,
            2, &zones_test, &report) == LAPISID_STATUS_OK);
    REQUIRE(report.reason == LAPISID_MEMORY_ZONES_OK &&
            report.logical_processor_index == LAPISID_LP_INDEX_UNKNOWN);
    REQUIRE(memcmp(&zones_test, &expected, sizeof(expected)) == 0);
    REQUIRE(lapisid_memory_zones_check(&zones_test) == LAPISID_STATUS_OK);
    return 0;
}

/* Build fails with status, reason and LP, with and without a report, and
 * writes nothing to the zones. */
static int zones_build_fails(const lapisid_svm_capability *capability,
                             uint32_t count, lapisid_status status,
                             lapisid_memory_zones_reason reason, uint32_t lp)
{
    lapisid_memory_zones before;
    lapisid_memory_zones_report report;
    memset(&zones_test, 0x5a, sizeof(zones_test));
    memcpy(&before, &zones_test, sizeof(before));
    report.reason = (lapisid_memory_zones_reason)99;
    report.logical_processor_index = UINT32_C(0x1234);
    REQUIRE(lapisid_memory_zones_build(capability, svm_captures, mtrr_captures,
            count, &zones_test, &report) == status);
    REQUIRE(report.reason == reason && report.logical_processor_index == lp);
    REQUIRE(memcmp(&zones_test, &before, sizeof(before)) == 0);
    REQUIRE(lapisid_memory_zones_build(capability, svm_captures, mtrr_captures,
            count, &zones_test, (lapisid_memory_zones_report *)0) == status);
    REQUIRE(memcmp(&zones_test, &before, sizeof(before)) == 0);
    return 0;
}

/* The fixture with one change fails as AUDIT_REQUIRED with reason at lp. */
#define ZONES_FAILS(capability, change, reason, lp) do { \
    zones_reset(); \
    change; \
    REQUIRE(zones_build_fails(capability, 2, LAPISID_STATUS_AUDIT_REQUIRED, \
            reason, lp) == 0); \
} while (0)

/* lapisid_memory_zone_at gives zone and segment end at address. */
static int zone_is(const lapisid_memory_zones *zones, uint64_t address,
                   uint32_t zone, uint64_t end)
{
    uint32_t got = 99;
    uint64_t got_end = 1;
    REQUIRE(lapisid_memory_zone_at(zones, address, &got, &got_end) ==
            LAPISID_STATUS_OK);
    REQUIRE(got == zone && got_end == end);
    return 0;
}

/* lapisid_memory_zone_at refuses and writes neither output. */
static int zone_refused(const lapisid_memory_zones *zones, uint64_t address,
                        uint32_t *zone, uint64_t *end)
{
    uint32_t zone_before = 0;
    uint64_t end_before = 0;
    if (zone != (uint32_t *)0)
        zone_before = *zone;
    if (end != (uint64_t *)0)
        end_before = *end;
    REQUIRE(lapisid_memory_zone_at(zones, address, zone, end) ==
            LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(zone == (uint32_t *)0 || *zone == zone_before);
    REQUIRE(end == (uint64_t *)0 || *end == end_before);
    return 0;
}

/* Zones as build would write them for two LPs. */
static void zones_set(lapisid_memory_zones *zones, uint64_t low_end,
                      uint64_t high_end, uint32_t width)
{
    memset(zones, 0, sizeof(*zones));
    zones->dram_low_end = low_end;
    zones->dram_high_end = high_end;
    zones->physical_address_bits = width;
    zones->logical_processor_count = 2;
    zones->built = 1;
}

static int test_memory_zones(void)
{
    static const lapisid_memory_zones_reason absent =
        LAPISID_MEMORY_ZONES_INVALID_ARGUMENT;
    static struct {
        lapisid_memory_zones_report report;
        lapisid_memory_zones zones;
    } report_below;
    static struct {
        lapisid_mtrr_lp_capture captures[2];
        lapisid_memory_zones_report report;
    } report_after;
    static struct {
        lapisid_mtrr_lp_capture captures[2];
        lapisid_memory_zones zones;
    } zones_after;
    const lapisid_status invalid = LAPISID_STATUS_INVALID_ARGUMENT;
    const uint64_t top52 = UINT64_C(1) << 52;
    const uint64_t top48 = UINT64_C(1) << 48;
    const uint64_t top44 = UINT64_C(1) << 44;
    const uint64_t top40 = UINT64_C(1) << 40;
    const uint64_t top33 = UINT64_C(1) << 33;
    const uint64_t top31 = UINT64_C(1) << 31;
    const uint64_t top_mem2_max = UINT64_C(0x000fffffff800000);
    lapisid_svm_capability capability;
    lapisid_svm_capability before;
    lapisid_svm_capability bad;
    lapisid_svm_capability w52;
    lapisid_svm_capability w40;
    lapisid_svm_capability w32;
    lapisid_svm_capability w31;
    lapisid_svm_capability sme;
    lapisid_svm_lp_capture svm_before[2];
    lapisid_memory_zones zones;
    lapisid_memory_zones_report report;
    union {
        uint64_t wide;
        uint32_t narrow[2];
    } shared;
    uint32_t zone = 7;
    uint64_t end = 9;
    uint32_t i;

    REQUIRE(sizeof(lapisid_memory_zones) == 32 &&
            sizeof(lapisid_memory_zones_report) == 8);
    REQUIRE(LAPISID_MSR_TOP_MEM == 0xC001001Au &&
            LAPISID_MSR_IORR_BASE0 == 0xC0010016u && LAPISID_IORR_COUNT == 2u &&
            LAPISID_IORR_MASK_VALID == (UINT64_C(1) << 11) &&
            LAPISID_SYSCFG_MTRR_VAR_DRAM_EN == (UINT64_C(1) << 20));

    /* The fixture: MtrrVarDramEn and MtrrTom2En on both LPs, TOP_MEM 3.25
     * GBytes, TOP_MEM2 17 GBytes, both IORR pairs 0. Inputs only read. */
    REQUIRE(mtrr_fixture(MTRR_TEST_SYSCFG, &capability) == 0);
    memcpy(&before, &capability, sizeof(before));
    memcpy(svm_before, svm_captures, sizeof(svm_before));
    memcpy(mtrr_captures_before, mtrr_captures, sizeof(mtrr_captures_before));
    REQUIRE(zones_build_is(&capability, ZONES_TEST_TOP_MEM,
            ZONES_TEST_TOP_MEM2, 48) == 0);
    REQUIRE(memcmp(&capability, &before, sizeof(before)) == 0);
    REQUIRE(memcmp(svm_captures, svm_before, sizeof(svm_before)) == 0);
    REQUIRE(memcmp(mtrr_captures, mtrr_captures_before,
            sizeof(mtrr_captures)) == 0);

    /* Its four segments, each edge from both sides. */
    REQUIRE(zone_is(&zones_test, 0, LAPISID_MEMORY_ZONE_DRAM,
            ZONES_TEST_TOP_MEM) == 0);
    REQUIRE(zone_is(&zones_test, ZONES_TEST_TOP_MEM - 1u,
            LAPISID_MEMORY_ZONE_DRAM, ZONES_TEST_TOP_MEM) == 0);
    REQUIRE(zone_is(&zones_test, ZONES_TEST_TOP_MEM, LAPISID_MEMORY_ZONE_MMIO,
            ZONES_4G) == 0);
    REQUIRE(zone_is(&zones_test, ZONES_4G - 1u, LAPISID_MEMORY_ZONE_MMIO,
            ZONES_4G) == 0);
    REQUIRE(zone_is(&zones_test, ZONES_4G, LAPISID_MEMORY_ZONE_DRAM,
            ZONES_TEST_TOP_MEM2) == 0);
    REQUIRE(zone_is(&zones_test, ZONES_TEST_TOP_MEM2 - 1u,
            LAPISID_MEMORY_ZONE_DRAM, ZONES_TEST_TOP_MEM2) == 0);
    REQUIRE(zone_is(&zones_test, ZONES_TEST_TOP_MEM2, LAPISID_MEMORY_ZONE_MMIO,
            top48) == 0);
    REQUIRE(zone_is(&zones_test, top48 - 1u, LAPISID_MEMORY_ZONE_MMIO,
            top48) == 0);
    REQUIRE(zone_refused(&zones_test, top48, &zone, &end) == 0);

    /* Raw values that change no zone may differ between LPs: the ignored
     * bits of TOP_MEM and TOP_MEM2, IORR fields while V is clear, and
     * MtrrFixDramModEn. */
    zones_reset();
    mtrr_captures[1].top_mem |= UINT64_C(0xfff00000007fffff);
    mtrr_captures[1].top_mem2 |= UINT64_C(0xfff00000007fffff);
    mtrr_captures[1].iorr_base[0] = UINT64_C(0xffffffffffffffff);
    mtrr_captures[1].iorr_mask[0] = ~LAPISID_IORR_MASK_VALID;
    mtrr_captures[0].iorr_base[1] = UINT64_C(0x00000000c0000018);
    mtrr_captures[0].iorr_mask[1] = UINT64_C(0x0000ffffc0000000);
    svm_captures[1].syscfg |= LAPISID_SYSCFG_MTRR_FIX_DRAM_MOD_EN;
    REQUIRE(zones_build_is(&capability, ZONES_TEST_TOP_MEM,
            ZONES_TEST_TOP_MEM2, 48) == 0);

    /* MtrrTom2En clear: TOP_MEM2 is not read, and everything from 4
     * GBytes up is MMIO, one segment with the MMIO below 4 GBytes. An LP
     * with MtrrTom2En and TOP_MEM2 at 4 GBytes routes the same. */
    zones_reset();
    svm_captures[0].syscfg = ZONES_SYSCFG_NO_TOM2;
    svm_captures[1].syscfg = ZONES_SYSCFG_NO_TOM2;
    mtrr_captures[0].top_mem2 = UINT64_C(0xffffffffffffffff);
    mtrr_captures[1].top_mem2 = 0;
    REQUIRE(zones_build_is(&capability, ZONES_TEST_TOP_MEM, ZONES_4G, 48) == 0);
    REQUIRE(zone_is(&zones_test, ZONES_TEST_TOP_MEM, LAPISID_MEMORY_ZONE_MMIO,
            top48) == 0);
    REQUIRE(zone_is(&zones_test, ZONES_4G, LAPISID_MEMORY_ZONE_MMIO,
            top48) == 0);
    zones_reset();
    svm_captures[1].syscfg = ZONES_SYSCFG_NO_TOM2;
    mtrr_captures[0].top_mem2 = ZONES_4G;
    REQUIRE(zones_build_is(&capability, ZONES_TEST_TOP_MEM, ZONES_4G, 48) == 0);

    /* Bounds: TOP_MEM 0 and 4 GBytes, TOP_MEM2 4 GBytes and 2^48. */
    zones_reset();
    zones_tops(ZONES_4G, ZONES_TEST_TOP_MEM2);
    REQUIRE(zones_build_is(&capability, ZONES_4G, ZONES_TEST_TOP_MEM2,
            48) == 0);
    REQUIRE(zone_is(&zones_test, 0, LAPISID_MEMORY_ZONE_DRAM,
            ZONES_TEST_TOP_MEM2) == 0);
    REQUIRE(zone_is(&zones_test, ZONES_4G - 1u, LAPISID_MEMORY_ZONE_DRAM,
            ZONES_TEST_TOP_MEM2) == 0);
    zones_tops(0, ZONES_TEST_TOP_MEM2);
    REQUIRE(zones_build_is(&capability, 0, ZONES_TEST_TOP_MEM2, 48) == 0);
    REQUIRE(zone_is(&zones_test, 0, LAPISID_MEMORY_ZONE_MMIO, ZONES_4G) == 0);
    zones_tops(ZONES_TEST_TOP_MEM, ZONES_4G);
    REQUIRE(zones_build_is(&capability, ZONES_TEST_TOP_MEM, ZONES_4G, 48) == 0);
    REQUIRE(zone_is(&zones_test, ZONES_TEST_TOP_MEM, LAPISID_MEMORY_ZONE_MMIO,
            top48) == 0);
    zones_tops(ZONES_TEST_TOP_MEM, top48);
    REQUIRE(zones_build_is(&capability, ZONES_TEST_TOP_MEM, top48, 48) == 0);
    REQUIRE(zone_is(&zones_test, ZONES_4G, LAPISID_MEMORY_ZONE_DRAM,
            top48) == 0);
    REQUIRE(zone_is(&zones_test, top48 - 1u, LAPISID_MEMORY_ZONE_DRAM,
            top48) == 0);
    zones_tops(ZONES_4G, top48);
    REQUIRE(zones_build_is(&capability, ZONES_4G, top48, 48) == 0);
    REQUIRE(zone_is(&zones_test, 0, LAPISID_MEMORY_ZONE_DRAM, top48) == 0);

    /* Each reason, at the LP that has it. */
    ZONES_FAILS(&capability,
        svm_captures[0].syscfg &= ~LAPISID_SYSCFG_MTRR_VAR_DRAM_EN,
        LAPISID_MEMORY_ZONES_TOP_MEM_DISABLED, 0);
    ZONES_FAILS(&capability,
        svm_captures[1].syscfg &= ~LAPISID_SYSCFG_MTRR_VAR_DRAM_EN,
        LAPISID_MEMORY_ZONES_TOP_MEM_DISABLED, 1);
    ZONES_FAILS(&capability, mtrr_captures[1].top_mem = ZONES_4G + ZONES_8M,
        LAPISID_MEMORY_ZONES_TOP_MEM_INVALID, 1);
    ZONES_FAILS(&capability,
        mtrr_captures[0].top_mem = UINT64_C(0x000fffffff800000),
        LAPISID_MEMORY_ZONES_TOP_MEM_INVALID, 0);
    ZONES_FAILS(&capability, mtrr_captures[1].top_mem2 = ZONES_4G - ZONES_8M,
        LAPISID_MEMORY_ZONES_TOP_MEM2_INVALID, 1);
    ZONES_FAILS(&capability, mtrr_captures[1].top_mem2 = 0,
        LAPISID_MEMORY_ZONES_TOP_MEM2_INVALID, 1);
    ZONES_FAILS(&capability, mtrr_captures[0].top_mem2 = top48 + ZONES_8M,
        LAPISID_MEMORY_ZONES_TOP_MEM2_INVALID, 0);
    ZONES_FAILS(&capability,
        mtrr_captures[0].iorr_mask[0] = LAPISID_IORR_MASK_VALID,
        LAPISID_MEMORY_ZONES_IORR_ENABLED, 0);
    ZONES_FAILS(&capability,
        mtrr_captures[1].iorr_mask[1] = UINT64_C(0x0000ffffc0000800),
        LAPISID_MEMORY_ZONES_IORR_ENABLED, 1);
    ZONES_FAILS(&capability, mtrr_captures[1].top_mem = UINT64_C(0xc0000000),
        LAPISID_MEMORY_ZONES_NOT_UNIFORM, 1);
    ZONES_FAILS(&capability,
        mtrr_captures[1].top_mem2 = UINT64_C(0x400000000),
        LAPISID_MEMORY_ZONES_NOT_UNIFORM, 1);
    ZONES_FAILS(&capability, svm_captures[1].syscfg = ZONES_SYSCFG_NO_TOM2,
        LAPISID_MEMORY_ZONES_NOT_UNIFORM, 1);
    ZONES_FAILS(&capability, (svm_captures[0].syscfg = ZONES_SYSCFG_NO_TOM2,
        mtrr_captures[0].top_mem2 = ZONES_4G),
        LAPISID_MEMORY_ZONES_NOT_UNIFORM, 1);

    /* Order: within an LP 4a to 4e, and every rule of an LP before the next
     * LP. */
    ZONES_FAILS(&capability,
        (svm_captures[1].syscfg &= ~LAPISID_SYSCFG_MTRR_VAR_DRAM_EN,
         mtrr_captures[1].top_mem = UINT64_C(0xffffffffffffffff),
         mtrr_captures[1].top_mem2 = 0,
         mtrr_captures[1].iorr_mask[0] = LAPISID_IORR_MASK_VALID),
        LAPISID_MEMORY_ZONES_TOP_MEM_DISABLED, 1);
    ZONES_FAILS(&capability,
        (mtrr_captures[1].top_mem = UINT64_C(0xffffffffffffffff),
         mtrr_captures[1].top_mem2 = 0,
         mtrr_captures[1].iorr_mask[0] = LAPISID_IORR_MASK_VALID),
        LAPISID_MEMORY_ZONES_TOP_MEM_INVALID, 1);
    ZONES_FAILS(&capability,
        (mtrr_captures[1].top_mem2 = 0,
         mtrr_captures[1].iorr_mask[0] = LAPISID_IORR_MASK_VALID),
        LAPISID_MEMORY_ZONES_TOP_MEM2_INVALID, 1);
    ZONES_FAILS(&capability,
        (mtrr_captures[1].iorr_mask[1] = LAPISID_IORR_MASK_VALID,
         mtrr_captures[1].top_mem = UINT64_C(0xc0000000)),
        LAPISID_MEMORY_ZONES_IORR_ENABLED, 1);
    ZONES_FAILS(&capability,
        (mtrr_captures[0].iorr_mask[1] = LAPISID_IORR_MASK_VALID,
         svm_captures[1].syscfg &= ~LAPISID_SYSCFG_MTRR_VAR_DRAM_EN),
        LAPISID_MEMORY_ZONES_IORR_ENABLED, 0);

    /* Width 40: TOP_MEM2 up to 2^40. */
    REQUIRE(npt_gate_capability(2, UINT32_C(0x00003028), MTRR_TEST_SYSCFG,
            &w40) == 0);
    REQUIRE(w40.physical_address_bits == 40);
    zones_reset();
    zones_tops(ZONES_TEST_TOP_MEM, top40);
    REQUIRE(zones_build_is(&w40, ZONES_TEST_TOP_MEM, top40, 40) == 0);
    REQUIRE(zone_is(&zones_test, top40 - 1u, LAPISID_MEMORY_ZONE_DRAM,
            top40) == 0);
    REQUIRE(zone_refused(&zones_test, top40, &zone, &end) == 0);
    ZONES_FAILS(&w40, mtrr_captures[1].top_mem2 = top40 + ZONES_8M,
        LAPISID_MEMORY_ZONES_TOP_MEM2_INVALID, 1);

    /* Width 32: no DRAM above 4 GBytes, so TOP_MEM2 only at 4 GBytes. */
    REQUIRE(npt_gate_capability(2, UINT32_C(0x00003020), MTRR_TEST_SYSCFG,
            &w32) == 0);
    REQUIRE(w32.physical_address_bits == 32);
    zones_reset();
    zones_tops(ZONES_TEST_TOP_MEM, ZONES_4G);
    REQUIRE(zones_build_is(&w32, ZONES_TEST_TOP_MEM, ZONES_4G, 32) == 0);
    REQUIRE(zone_is(&zones_test, ZONES_TEST_TOP_MEM, LAPISID_MEMORY_ZONE_MMIO,
            ZONES_4G) == 0);
    REQUIRE(zone_refused(&zones_test, ZONES_4G, &zone, &end) == 0);
    zones_tops(ZONES_4G, ZONES_4G);
    REQUIRE(zones_build_is(&w32, ZONES_4G, ZONES_4G, 32) == 0);
    REQUIRE(zone_is(&zones_test, 0, LAPISID_MEMORY_ZONE_DRAM, ZONES_4G) == 0);
    ZONES_FAILS(&w32, (zones_tops(ZONES_TEST_TOP_MEM, ZONES_4G),
        mtrr_captures[1].top_mem2 = ZONES_4G + ZONES_8M),
        LAPISID_MEMORY_ZONES_TOP_MEM2_INVALID, 1);

    /* Width 31: TOP_MEM up to 2^31, and MtrrTom2En refused. */
    REQUIRE(npt_gate_capability(2, UINT32_C(0x0000301f), MTRR_TEST_SYSCFG,
            &w31) == 0);
    REQUIRE(w31.physical_address_bits == 31);
    zones_reset();
    svm_captures[0].syscfg = ZONES_SYSCFG_NO_TOM2;
    svm_captures[1].syscfg = ZONES_SYSCFG_NO_TOM2;
    zones_tops(top31, ZONES_4G);
    REQUIRE(zones_build_is(&w31, top31, ZONES_4G, 31) == 0);
    REQUIRE(zone_is(&zones_test, top31 - 1u, LAPISID_MEMORY_ZONE_DRAM,
            top31) == 0);
    REQUIRE(zone_refused(&zones_test, top31, &zone, &end) == 0);
    zones_tops(UINT64_C(0x40000000), ZONES_4G);
    REQUIRE(zones_build_is(&w31, UINT64_C(0x40000000), ZONES_4G, 31) == 0);
    REQUIRE(zone_is(&zones_test, UINT64_C(0x40000000),
            LAPISID_MEMORY_ZONE_MMIO, top31) == 0);
    mtrr_captures[1].top_mem = top31 + ZONES_8M;
    mtrr_captures[0].top_mem = top31 + ZONES_8M;
    REQUIRE(zones_build_fails(&w31, 2, LAPISID_STATUS_AUDIT_REQUIRED,
            LAPISID_MEMORY_ZONES_TOP_MEM_INVALID, 0) == 0);
    ZONES_FAILS(&w31, zones_tops(top31, ZONES_4G),
        LAPISID_MEMORY_ZONES_TOP_MEM2_INVALID, 0);

    /* Width 52: every bit of TOP_MEM2[51:23] is an address bit. */
    REQUIRE(npt_gate_capability(2, UINT32_C(0x00003034), MTRR_TEST_SYSCFG,
            &w52) == 0);
    REQUIRE(w52.physical_address_bits == 52);
    zones_reset();
    zones_tops(ZONES_TEST_TOP_MEM, top_mem2_max);
    REQUIRE(zones_build_is(&w52, ZONES_TEST_TOP_MEM, top_mem2_max, 52) == 0);
    REQUIRE(zone_is(&zones_test, top_mem2_max - 1u, LAPISID_MEMORY_ZONE_DRAM,
            top_mem2_max) == 0);
    REQUIRE(zone_is(&zones_test, top_mem2_max, LAPISID_MEMORY_ZONE_MMIO,
            top52) == 0);
    REQUIRE(zone_refused(&zones_test, top52, &zone, &end) == 0);

    /* Memory encryption, effective width 43: the zones keep the physical
     * width 48, so TOP_MEM2 may lie above 2^43; the NPT space maps nothing
     * there (memory_zones.h). */
    REQUIRE(npt_gate_capability(2, 0, MTRR_TEST_SYSCFG |
            LAPISID_SYSCFG_MEM_ENCRYPTION_MODE_EN, &sme) == 0);
    REQUIRE(sme.physical_address_bits == 48 &&
            sme.effective_physical_address_bits == 43);
    zones_reset();
    zones_tops(ZONES_TEST_TOP_MEM, top44);
    REQUIRE(zones_build_is(&sme, ZONES_TEST_TOP_MEM, top44, 48) == 0);
    REQUIRE(zone_is(&zones_test, top44, LAPISID_MEMORY_ZONE_MMIO,
            top48) == 0);

    /* Arguments: NULLs before the capability, the capability before the
     * LP count and the output's overlap. */
    zones_reset();
    for (i = 0; i < 5u; ++i) {
        const lapisid_svm_capability *c = i == 0 ?
            (const lapisid_svm_capability *)0 : &capability;
        const lapisid_svm_lp_capture *s = i == 1 ?
            (const lapisid_svm_lp_capture *)0 : svm_captures;
        const lapisid_mtrr_lp_capture *m = i == 2 ?
            (const lapisid_mtrr_lp_capture *)0 : mtrr_captures;
        lapisid_memory_zones *z = i == 3 ? (lapisid_memory_zones *)0 :
            &zones_test;
        memcpy(&bad, &capability, sizeof(bad));
        bad.asid_count = 1;
        if (i == 4)
            c = &bad;
        report.reason = (lapisid_memory_zones_reason)99;
        report.logical_processor_index = 0;
        memset(&zones_test, 0x5a, sizeof(zones_test));
        memcpy(&zones, &zones_test, sizeof(zones));
        REQUIRE(lapisid_memory_zones_build(c, s, m, 2, z, &report) ==
                (i == 4 ? LAPISID_STATUS_UNSUPPORTED : invalid));
        REQUIRE(report.reason == (i == 4 ?
                LAPISID_MEMORY_ZONES_CAPABILITY_INVALID : absent) &&
                report.logical_processor_index == LAPISID_LP_INDEX_UNKNOWN);
        REQUIRE(memcmp(&zones_test, &zones, sizeof(zones)) == 0);
        REQUIRE(lapisid_memory_zones_build(c, s, m, 2, z,
                (lapisid_memory_zones_report *)0) ==
                (i == 4 ? LAPISID_STATUS_UNSUPPORTED : invalid));
        REQUIRE(memcmp(&zones_test, &zones, sizeof(zones)) == 0);
    }
    REQUIRE(lapisid_memory_zones_build(&bad, (const lapisid_svm_lp_capture *)0,
            mtrr_captures, 2, &zones_test, &report) == invalid);
    REQUIRE(report.reason == absent);
    /* A NULL array is not a range at 0, even with the largest count. */
    report.reason = (lapisid_memory_zones_reason)99;
    report.logical_processor_index = 0;
    memset(&zones_test, 0x5a, sizeof(zones_test));
    memcpy(&zones, &zones_test, sizeof(zones));
    REQUIRE(lapisid_memory_zones_build(&capability,
            (const lapisid_svm_lp_capture *)0,
            (const lapisid_mtrr_lp_capture *)0, UINT32_C(0xffffffff),
            &zones_test, &report) == invalid);
    REQUIRE(report.reason == absent &&
            report.logical_processor_index == LAPISID_LP_INDEX_UNKNOWN);
    REQUIRE(memcmp(&zones_test, &zones, sizeof(zones)) == 0);
    REQUIRE(zones_build_fails(&bad, 1, LAPISID_STATUS_UNSUPPORTED,
            LAPISID_MEMORY_ZONES_CAPABILITY_INVALID,
            LAPISID_LP_INDEX_UNKNOWN) == 0);
    REQUIRE(zones_build_fails(&capability, 1, invalid, absent,
            LAPISID_LP_INDEX_UNKNOWN) == 0);
    REQUIRE(zones_build_fails(&capability, 3, invalid, absent,
            LAPISID_LP_INDEX_UNKNOWN) == 0);

    /* The output over an input: refused with a report, the input intact.
     * The report over an input or the output: refused, nothing written. */
    for (i = 0; i < 3u; ++i) {
        const lapisid_svm_capability *c = &capability;
        const lapisid_svm_lp_capture *s = svm_captures;
        const lapisid_mtrr_lp_capture *m = mtrr_captures;
        unsigned char alias_before[sizeof(zones_alias)];
        memset(&zones_alias, 0, sizeof(zones_alias));
        if (i == 0) {
            memcpy(&zones_alias.capability, &capability, sizeof(capability));
            c = &zones_alias.capability;
        } else if (i == 1) {
            memcpy(zones_alias.svm, svm_captures, sizeof(zones_alias.svm));
            s = zones_alias.svm;
        } else {
            memcpy(zones_alias.mtrr, mtrr_captures, sizeof(zones_alias.mtrr));
            m = zones_alias.mtrr;
        }
        memcpy(alias_before, &zones_alias, sizeof(alias_before));
        report.reason = (lapisid_memory_zones_reason)99;
        report.logical_processor_index = 0;
        REQUIRE(lapisid_memory_zones_build(c, s, m, 2, &zones_alias.zones,
                &report) == invalid);
        REQUIRE(report.reason == absent &&
                report.logical_processor_index == LAPISID_LP_INDEX_UNKNOWN);
        REQUIRE(memcmp(&zones_alias, alias_before, sizeof(alias_before)) == 0);
        report.reason = (lapisid_memory_zones_reason)99;
        memset(&zones_test, 0x5a, sizeof(zones_test));
        memcpy(&zones, &zones_test, sizeof(zones));
        REQUIRE(lapisid_memory_zones_build(c, s, m, 2, &zones_test,
                &zones_alias.report) == invalid);
        REQUIRE(memcmp(&zones_alias, alias_before, sizeof(alias_before)) == 0);
        REQUIRE(memcmp(&zones_test, &zones, sizeof(zones)) == 0);
    }
    memset(&zones_alias, 0x5a, sizeof(zones_alias));
    REQUIRE(lapisid_memory_zones_build(&capability, svm_captures,
            mtrr_captures, 2, &zones_alias.zones, &zones_alias.report) ==
            invalid);
    for (i = 0; i < sizeof(zones_alias.words) / sizeof(zones_alias.words[0]);
         ++i)
        REQUIRE(zones_alias.words[i] == UINT64_C(0x5a5a5a5a5a5a5a5a));
    REQUIRE(zones_build_is(&capability, ZONES_TEST_TOP_MEM,
            ZONES_TEST_TOP_MEM2, 48) == 0);

    /* Overlap from below: the output 8 bytes below the MTRR captures it
     * overlaps is refused with a report, and the report 4 bytes below the
     * output it overlaps is refused without a write. Placed just below or
     * just after, not over, each succeeds. */
    REQUIRE((size_t)((unsigned char *)zones_alias.shifted.mtrr -
            (unsigned char *)&zones_alias) == 8u &&
            (size_t)((unsigned char *)&report_below.zones -
            (unsigned char *)&report_below) == 8u);
    memset(&zones_alias, 0, sizeof(zones_alias));
    memcpy(zones_alias.shifted.mtrr, mtrr_captures,
           sizeof(zones_alias.shifted.mtrr));
    memcpy(zones_alias_before, &zones_alias, sizeof(zones_alias_before));
    report.reason = (lapisid_memory_zones_reason)99;
    report.logical_processor_index = 0;
    REQUIRE(lapisid_memory_zones_build(&capability, svm_captures,
            zones_alias.shifted.mtrr, 2, &zones_alias.zones, &report) ==
            invalid);
    REQUIRE(report.reason == absent &&
            report.logical_processor_index == LAPISID_LP_INDEX_UNKNOWN);
    REQUIRE(memcmp(&zones_alias, zones_alias_before,
            sizeof(zones_alias_before)) == 0);
    memset(&report_below, 0x5a, sizeof(report_below));
    memcpy(zones_alias_before, &report_below, sizeof(report_below));
    REQUIRE(lapisid_memory_zones_build(&capability, svm_captures,
            mtrr_captures, 2, &report_below.zones,
            (lapisid_memory_zones_report *)(void *)
            ((unsigned char *)&report_below + 4)) == invalid);
    REQUIRE(memcmp(&report_below, zones_alias_before,
            sizeof(report_below)) == 0);
    REQUIRE(lapisid_memory_zones_build(&capability, svm_captures,
            mtrr_captures, 2, &report_below.zones, &report_below.report) ==
            LAPISID_STATUS_OK);
    REQUIRE(report_below.report.reason == LAPISID_MEMORY_ZONES_OK &&
            memcmp(&report_below.zones, &zones_test, sizeof(zones_test)) == 0);
    memcpy(report_after.captures, mtrr_captures, sizeof(report_after.captures));
    REQUIRE(lapisid_memory_zones_build(&capability, svm_captures,
            report_after.captures, 2, &zones, &report_after.report) ==
            LAPISID_STATUS_OK);
    REQUIRE(report_after.report.reason == LAPISID_MEMORY_ZONES_OK);
    memcpy(zones_after.captures, mtrr_captures, sizeof(zones_after.captures));
    REQUIRE(lapisid_memory_zones_build(&capability, svm_captures,
            zones_after.captures, 2, &zones_after.zones,
            (lapisid_memory_zones_report *)0) == LAPISID_STATUS_OK);
    REQUIRE(memcmp(&zones_after.zones, &zones_test, sizeof(zones_test)) == 0);
    /* The report's overlap is checked before the NULLs: a report over the
     * capability, with a NULL input, is refused without a write. */
    memset(&zones_alias, 0, sizeof(zones_alias));
    memcpy(&zones_alias.capability, &capability, sizeof(capability));
    memcpy(zones_alias_before, &zones_alias, sizeof(zones_alias_before));
    REQUIRE(lapisid_memory_zones_build(&zones_alias.capability,
            (const lapisid_svm_lp_capture *)0, mtrr_captures, 2, &zones_test,
            &zones_alias.report) == invalid);
    REQUIRE(memcmp(&zones_alias, zones_alias_before,
            sizeof(zones_alias_before)) == 0);

    /* check: every field build writes, at and past its bounds. */
    REQUIRE(lapisid_memory_zones_check((const lapisid_memory_zones *)0) ==
            invalid);
    zones_set(&zones, ZONES_TEST_TOP_MEM, ZONES_TEST_TOP_MEM2, 48);
    REQUIRE(memcmp(&zones, &zones_test, sizeof(zones)) == 0);
    REQUIRE(lapisid_memory_zones_check(&zones) == LAPISID_STATUS_OK);
    zones.built = 0;
    REQUIRE(lapisid_memory_zones_check(&zones) == invalid);
    zones.built = 2;
    REQUIRE(lapisid_memory_zones_check(&zones) == invalid);
    zones_set(&zones, ZONES_TEST_TOP_MEM, ZONES_TEST_TOP_MEM2, 48);
    zones.reserved = 1;
    REQUIRE(lapisid_memory_zones_check(&zones) == invalid);
    zones_set(&zones, ZONES_TEST_TOP_MEM, ZONES_TEST_TOP_MEM2, 0);
    REQUIRE(lapisid_memory_zones_check(&zones) == invalid);
    /* (0, 4 GBytes) passes every other rule at width 0, so only the width
     * bound refuses it; width 1 is the smallest accepted. */
    zones_set(&zones, 0, ZONES_4G, 0);
    REQUIRE(lapisid_memory_zones_check(&zones) == invalid);
    zones_set(&zones, 0, ZONES_4G, 1);
    REQUIRE(lapisid_memory_zones_check(&zones) == LAPISID_STATUS_OK);
    REQUIRE(zone_is(&zones, 1, LAPISID_MEMORY_ZONE_MMIO, 2) == 0);
    zones_set(&zones, ZONES_TEST_TOP_MEM, ZONES_TEST_TOP_MEM2, 53);
    REQUIRE(lapisid_memory_zones_check(&zones) == invalid);
    zones_set(&zones, ZONES_TEST_TOP_MEM, ZONES_TEST_TOP_MEM2, 52);
    REQUIRE(lapisid_memory_zones_check(&zones) == LAPISID_STATUS_OK);
    zones.logical_processor_count = 0;
    REQUIRE(lapisid_memory_zones_check(&zones) == invalid);
    zones.logical_processor_count = LAPISID_LP_MAX_COUNT + 1u;
    REQUIRE(lapisid_memory_zones_check(&zones) == invalid);
    zones.logical_processor_count = LAPISID_LP_MAX_COUNT;
    REQUIRE(lapisid_memory_zones_check(&zones) == LAPISID_STATUS_OK);
    zones_set(&zones, ZONES_TEST_TOP_MEM + ZONES_8M / 2u, ZONES_TEST_TOP_MEM2,
              48);
    REQUIRE(lapisid_memory_zones_check(&zones) == invalid);
    zones_set(&zones, ZONES_4G + ZONES_8M, ZONES_TEST_TOP_MEM2, 48);
    REQUIRE(lapisid_memory_zones_check(&zones) == invalid);
    zones_set(&zones, ZONES_4G, ZONES_TEST_TOP_MEM2, 48);
    REQUIRE(lapisid_memory_zones_check(&zones) == LAPISID_STATUS_OK);
    zones_set(&zones, ZONES_TEST_TOP_MEM, ZONES_4G - ZONES_8M, 48);
    REQUIRE(lapisid_memory_zones_check(&zones) == invalid);
    zones_set(&zones, ZONES_TEST_TOP_MEM, ZONES_TEST_TOP_MEM2 + ZONES_8M / 2u,
              48);
    REQUIRE(lapisid_memory_zones_check(&zones) == invalid);
    zones_set(&zones, ZONES_TEST_TOP_MEM, top48 + ZONES_8M, 48);
    REQUIRE(lapisid_memory_zones_check(&zones) == invalid);
    zones_set(&zones, ZONES_TEST_TOP_MEM, top48, 48);
    REQUIRE(lapisid_memory_zones_check(&zones) == LAPISID_STATUS_OK);
    zones_set(&zones, top31, ZONES_4G, 31);
    REQUIRE(lapisid_memory_zones_check(&zones) == LAPISID_STATUS_OK);
    zones_set(&zones, top31 + ZONES_8M, ZONES_4G, 31);
    REQUIRE(lapisid_memory_zones_check(&zones) == invalid);
    zones_set(&zones, top31, ZONES_4G + ZONES_8M, 31);
    REQUIRE(lapisid_memory_zones_check(&zones) == invalid);
    zones_set(&zones, ZONES_4G, ZONES_4G, 32);
    REQUIRE(lapisid_memory_zones_check(&zones) == LAPISID_STATUS_OK);
    zones_set(&zones, ZONES_4G, ZONES_4G + ZONES_8M, 32);
    REQUIRE(lapisid_memory_zones_check(&zones) == invalid);

    /* zone_at joins an empty segment's neighbours. */
    zones_set(&zones, 0, ZONES_4G, 48);
    REQUIRE(zone_is(&zones, 0, LAPISID_MEMORY_ZONE_MMIO, top48) == 0);
    zones_set(&zones, 0, ZONES_TEST_TOP_MEM2, 48);
    REQUIRE(zone_is(&zones, 0, LAPISID_MEMORY_ZONE_MMIO, ZONES_4G) == 0);
    REQUIRE(zone_is(&zones, ZONES_4G, LAPISID_MEMORY_ZONE_DRAM,
            ZONES_TEST_TOP_MEM2) == 0);
    zones_set(&zones, ZONES_4G, ZONES_4G, 48);
    REQUIRE(zone_is(&zones, 0, LAPISID_MEMORY_ZONE_DRAM, ZONES_4G) == 0);
    REQUIRE(zone_is(&zones, ZONES_4G, LAPISID_MEMORY_ZONE_MMIO, top48) == 0);
    zones_set(&zones, ZONES_TEST_TOP_MEM, ZONES_4G, 33);
    REQUIRE(zone_is(&zones, ZONES_TEST_TOP_MEM, LAPISID_MEMORY_ZONE_MMIO,
            top33) == 0);
    zones_set(&zones, ZONES_TEST_TOP_MEM, top33, 33);
    REQUIRE(zone_is(&zones, ZONES_TEST_TOP_MEM, LAPISID_MEMORY_ZONE_MMIO,
            ZONES_4G) == 0);
    REQUIRE(zone_is(&zones, ZONES_4G, LAPISID_MEMORY_ZONE_DRAM, top33) == 0);
    zones_set(&zones, 0, ZONES_4G, 31);
    REQUIRE(zone_is(&zones, 0, LAPISID_MEMORY_ZONE_MMIO, top31) == 0);

    /* zone_at refuses without writing: NULLs, zones check fails, an output
     * over the zones or over the other output. */
    zones_set(&zones, ZONES_TEST_TOP_MEM, ZONES_TEST_TOP_MEM2, 48);
    zone = 7;
    end = 9;
    REQUIRE(zone_refused((const lapisid_memory_zones *)0, 0, &zone,
            &end) == 0);
    REQUIRE(zone_refused(&zones, 0, (uint32_t *)0, &end) == 0);
    REQUIRE(zone_refused(&zones, 0, &zone, (uint64_t *)0) == 0);
    zones.built = 0;
    REQUIRE(zone_refused(&zones, 0, &zone, &end) == 0);
    zones.built = 1;
    REQUIRE(zone_refused(&zones, 0, &zones.reserved, &end) == 0);
    REQUIRE(zone_refused(&zones, 0, &zone, &zones.dram_high_end) == 0);
    shared.wide = 0;
    REQUIRE(zone_refused(&zones, 0, &shared.narrow[0], &shared.wide) == 0);
    REQUIRE(zone_is(&zones, 0, LAPISID_MEMORY_ZONE_DRAM,
            ZONES_TEST_TOP_MEM) == 0);
    return 0;
}

static int test_latency_policy(void)
{
    uint64_t samples[LAPISID_LATENCY_SAMPLE_COUNT];
    uint64_t unchanged[LAPISID_LATENCY_SAMPLE_COUNT];
    lapisid_latency_summary reference;
    lapisid_latency_summary active;
    lapisid_latency_summary sentinel;
    size_t i;
    for (i = 0; i < LAPISID_LATENCY_SAMPLE_COUNT; ++i)
        samples[i] = (uint64_t)(i + 1u);
    memcpy(unchanged, samples, sizeof(samples));
    REQUIRE(lapisid_latency_summarize(samples, LAPISID_LATENCY_SAMPLE_COUNT, &reference) == LAPISID_STATUS_OK);
    REQUIRE(reference.median == 16 && reference.q1 == 8 && reference.q3 == 24);
    REQUIRE(reference.p95 == 30 && reference.p99 == 31);
    REQUIRE(memcmp(samples, unchanged, sizeof(samples)) == 0);
    active = reference;
    REQUIRE(lapisid_latency_budget_check(&reference, &active, 0) == LAPISID_STATUS_OK);
    active.p95++;
    REQUIRE(lapisid_latency_budget_check(&reference, &active, 0) == LAPISID_STATUS_AUDIT_REQUIRED);
    active = reference;
    active.p99++;
    REQUIRE(lapisid_latency_budget_check(&reference, &active, 0) == LAPISID_STATUS_AUDIT_REQUIRED);
    active = reference;
    active.median++;
    REQUIRE(lapisid_latency_budget_check(&reference, &active, 0) == LAPISID_STATUS_AUDIT_REQUIRED);
    REQUIRE(lapisid_latency_budget_check((const lapisid_latency_summary *)0, &active, 0) == LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_latency_budget_check(&reference, (const lapisid_latency_summary *)0, 0) == LAPISID_STATUS_INVALID_ARGUMENT);
    for (i = 0; i < LAPISID_LATENCY_SAMPLE_COUNT; ++i)
        samples[i] = (uint64_t)(32u - i);
    REQUIRE(lapisid_latency_summarize(samples, LAPISID_LATENCY_SAMPLE_COUNT, &active) == LAPISID_STATUS_OK);
    REQUIRE(memcmp(&active, &reference, sizeof(active)) == 0);
    for (i = 0; i < LAPISID_LATENCY_SAMPLE_COUNT; ++i)
        samples[i] = UINT64_MAX - (uint64_t)i;
    REQUIRE(lapisid_latency_summarize(samples, LAPISID_LATENCY_SAMPLE_COUNT, &reference) == LAPISID_STATUS_OK);
    REQUIRE(reference.median == UINT64_MAX - 16u && reference.q1 == UINT64_MAX - 24u &&
            reference.q3 == UINT64_MAX - 8u && reference.p95 == UINT64_MAX - 2u &&
            reference.p99 == UINT64_MAX - 1u);
    active = reference;
    REQUIRE(lapisid_latency_budget_check(&reference, &active, UINT64_MAX) == LAPISID_STATUS_OK);
    for (i = 0; i < LAPISID_LATENCY_SAMPLE_COUNT; ++i)
        samples[i] = 500u;
    REQUIRE(lapisid_latency_summarize(samples, LAPISID_LATENCY_SAMPLE_COUNT, &reference) == LAPISID_STATUS_OK);
    REQUIRE(reference.median == 500 && reference.q3 - reference.q1 == 0);
    memset(&sentinel, 0xa5, sizeof(sentinel));
    active = sentinel;
    REQUIRE(lapisid_latency_summarize(samples, LAPISID_LATENCY_SAMPLE_COUNT - 1u, &active) == LAPISID_STATUS_UNSUPPORTED);
    REQUIRE(memcmp(&active, &sentinel, sizeof(active)) == 0);
    REQUIRE(lapisid_latency_summarize((const uint64_t *)0, LAPISID_LATENCY_SAMPLE_COUNT, &active) == LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_latency_summarize(samples, LAPISID_LATENCY_SAMPLE_COUNT,
                                      (lapisid_latency_summary *)0) == LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(memcmp(&active, &sentinel, sizeof(active)) == 0);
    return 0;
}

static int test_uefi_exit_status(void)
{
    static const lapisid_status statuses[] = {
        LAPISID_STATUS_OK, LAPISID_STATUS_INVALID_ARGUMENT,
        LAPISID_STATUS_NOT_INITIALIZED, LAPISID_STATUS_UNSUPPORTED,
        LAPISID_STATUS_AUDIT_REQUIRED, LAPISID_STATUS_BOOT_NOT_AVAILABLE,
        (lapisid_status)99
    };
    size_t i;
    /* Literals follow the EDK2 MdePkg Base.h x64 encoding:
     * EFI error = high bit | UEFI status code. */
    REQUIRE(LAPISID_EFI_ERROR_BIT == 0x8000000000000000ull);
    REQUIRE(lapisid_uefi_exit_status(LAPISID_STATUS_OK) == 0x8000000000000013ull);                /* NOT_STARTED */
    REQUIRE(lapisid_uefi_exit_status(LAPISID_STATUS_INVALID_ARGUMENT) == 0x8000000000000002ull);   /* INVALID_PARAMETER */
    REQUIRE(lapisid_uefi_exit_status(LAPISID_STATUS_NOT_INITIALIZED) == 0x8000000000000006ull);    /* NOT_READY */
    REQUIRE(lapisid_uefi_exit_status(LAPISID_STATUS_UNSUPPORTED) == 0x8000000000000003ull);        /* UNSUPPORTED */
    REQUIRE(lapisid_uefi_exit_status(LAPISID_STATUS_AUDIT_REQUIRED) == 0x800000000000000Full);     /* ACCESS_DENIED */
    REQUIRE(lapisid_uefi_exit_status(LAPISID_STATUS_BOOT_NOT_AVAILABLE) == 0x8000000000000013ull); /* NOT_STARTED */
    REQUIRE(lapisid_uefi_exit_status((lapisid_status)99) == 0x8000000000000015ull);                /* ABORTED */
    /* Never EFI_SUCCESS and never a warning: the high bit is always set. */
    for (i = 0; i < sizeof(statuses) / sizeof(statuses[0]); ++i)
        REQUIRE((lapisid_uefi_exit_status(statuses[i]) & LAPISID_EFI_ERROR_BIT) != 0);
    /* The skeleton's requirements are incomplete, so activation reports
     * AUDIT_REQUIRED and efi_main returns EFI_ACCESS_DENIED. */
    REQUIRE(efi_main((lapisid_uefi_handle)0, (struct lapisid_uefi_system_table *)0) == LAPISID_EFI_ACCESS_DENIED);
    return 0;
}

/* UEFI memory map classification (docs/18 section 19). The memory map is
 * synthetic, in the shape AMD desktop firmware reports, on the MTRR
 * fixture's zones (DRAM below 3.25 GBytes and from 4 to 17 GBytes, local
 * APIC at FEE00000h), with the NPT ledger's range A at 128 MBytes and its
 * range B at 8 GBytes, each inside a ReservedMemoryType descriptor, and no
 * device cut unless a test adds some. */
#define SOURCES_TEST_DESCRIPTORS 24u
#define SOURCES_TEST_RANGES 12u
#define SOURCES_TEST_REGIONS 17u
#define SOURCES_MAP_CAPACITY (LAPISID_NPT_SOURCES_MAX_DESCRIPTORS + 1u)
#define SOURCES_OUT_CAPACITY (LAPISID_NPT_MAX_REGIONS + 8u)
#define SOURCES_LEDGER_A UINT64_C(0x08000000)
#define SOURCES_LEDGER_A_SIZE UINT64_C(0x00100000)
#define SOURCES_LEDGER_B UINT64_C(0x200000000)
#define SOURCES_LEDGER_B_SIZE UINT64_C(0x10000)
#define SOURCES_TOP_48 (UINT64_C(0x1000000000000) - UINT64_C(0x300000000))
#define SOURCES_TOP_43 (UINT64_C(0x80000000000) - UINT64_C(0x300000000))
#define SRC_RES LAPISID_EFI_RESERVED_MEMORY_TYPE
#define SRC_CONV LAPISID_EFI_CONVENTIONAL_MEMORY
#define SRC_NVS LAPISID_EFI_ACPI_MEMORY_NVS
#define SRC_UNUSABLE LAPISID_EFI_UNUSABLE_MEMORY
#define SRC_MMIO LAPISID_EFI_MEMORY_MAPPED_IO
#define SRC_D(start, end, type) \
    {UINT64_C(start), (UINT64_C(end) - UINT64_C(start)) / UINT64_C(0x1000), \
     type, 0}

static const lapisid_memory_descriptor sources_map_fixture[SOURCES_TEST_DESCRIPTORS] = {
    SRC_D(0x000000000, 0x00009f000, SRC_CONV),
    SRC_D(0x00009f000, 0x0000a0000, SRC_RES),          /* EBDA */
    SRC_D(0x0000e0000, 0x000100000, SRC_RES),          /* BIOS */
    SRC_D(0x000100000, 0x008000000, SRC_CONV),
    SRC_D(0x008000000, 0x008100000, SRC_RES),          /* ledger range A */
    SRC_D(0x008100000, 0x009000000, LAPISID_EFI_BOOT_SERVICES_DATA),
    SRC_D(0x009000000, 0x009100000, LAPISID_EFI_LOADER_CODE),
    SRC_D(0x009100000, 0x0b0000000, SRC_CONV),
    SRC_D(0x0b0000000, 0x0b0100000, LAPISID_EFI_RUNTIME_SERVICES_CODE),
    SRC_D(0x0b0100000, 0x0b0200000, LAPISID_EFI_RUNTIME_SERVICES_DATA),
    SRC_D(0x0b0200000, 0x0b0300000, LAPISID_EFI_ACPI_RECLAIM_MEMORY),
    SRC_D(0x0b0300000, 0x0b0400000, SRC_NVS),
    SRC_D(0x0b0400000, 0x0b0500000, SRC_UNUSABLE),
    SRC_D(0x0b0500000, 0x0c8000000, SRC_CONV),
    SRC_D(0x0c8000000, 0x0d0000000, SRC_RES),          /* below TOP_MEM */
    SRC_D(0x0e0000000, 0x0f0000000, SRC_RES),          /* ECAM */
    SRC_D(0x0fec00000, 0x0fec01000, SRC_MMIO),         /* I/O APIC */
    SRC_D(0x0fed40000, 0x0fed45000, SRC_RES),          /* TPM TIS */
    SRC_D(0x0fed80000, 0x0fed81000, SRC_RES),          /* FCH ACPI MMIO */
    SRC_D(0x0fee00000, 0x0fee01000, SRC_MMIO),         /* local APIC */
    SRC_D(0x0ff000000, 0x100000000, SRC_MMIO),         /* flash */
    SRC_D(0x100000000, 0x200000000, SRC_CONV),
    SRC_D(0x200000000, 0x200010000, SRC_RES),          /* ledger range B */
    SRC_D(0x200010000, 0x440000000, SRC_CONV)
};

/* RAM R|W|X (audited), firmware data and legacy R|W, low MMIO READ only;
 * the ledger ranges, the UnusableMemory descriptor, the TIS pages and the
 * interrupt range (with the local APIC page) cut out; nothing from 17
 * GBytes up. */
static const lapisid_npt_source_range sources_expected[SOURCES_TEST_RANGES] = {
    {UINT64_C(0x000000000), UINT64_C(0x00009f000), 7, 1, {0, 0, 0, 0, 0, 0}},
    {UINT64_C(0x00009f000), UINT64_C(0x000061000), 3, 0, {0, 0, 0, 0, 0, 0}},
    {UINT64_C(0x000100000), UINT64_C(0x007f00000), 7, 1, {0, 0, 0, 0, 0, 0}},
    {UINT64_C(0x008100000), UINT64_C(0x0a8200000), 7, 1, {0, 0, 0, 0, 0, 0}},
    {UINT64_C(0x0b0300000), UINT64_C(0x000100000), 3, 0, {0, 0, 0, 0, 0, 0}},
    {UINT64_C(0x0b0500000), UINT64_C(0x017b00000), 7, 1, {0, 0, 0, 0, 0, 0}},
    {UINT64_C(0x0c8000000), UINT64_C(0x008000000), 3, 0, {0, 0, 0, 0, 0, 0}},
    {UINT64_C(0x0d0000000), UINT64_C(0x02ed40000), 1, 0, {0, 0, 0, 0, 0, 0}},
    {UINT64_C(0x0fed45000), UINT64_C(0x0000bb000), 1, 0, {0, 0, 0, 0, 0, 0}},
    {UINT64_C(0x0fef00000), UINT64_C(0x001100000), 1, 0, {0, 0, 0, 0, 0, 0}},
    {UINT64_C(0x100000000), UINT64_C(0x100000000), 7, 1, {0, 0, 0, 0, 0, 0}},
    {UINT64_C(0x200010000), UINT64_C(0x23fff0000), 7, 1, {0, 0, 0, 0, 0, 0}}
};

/* lapisid_npt_regions_build's output for them with the example host PAT:
 * the legacy range cut at its five fixed-range MTRR runs, the low MMIO
 * range at D8000000h (WC with PAT index 1, then UC). */
static const lapisid_npt_region sources_expected_regions[SOURCES_TEST_REGIONS] = {
    {UINT64_C(0x000000000), UINT64_C(0x00009f000), 7, 0, 1, {0, 0, 0, 0, 0}},
    {UINT64_C(0x00009f000), UINT64_C(0x000001000), 3, 0, 0, {0, 0, 0, 0, 0}},
    {UINT64_C(0x0000a0000), UINT64_C(0x000020000), 3, 0, 0, {0, 0, 0, 0, 0}},
    {UINT64_C(0x0000c0000), UINT64_C(0x00000c000), 3, 0, 0, {0, 0, 0, 0, 0}},
    {UINT64_C(0x0000cc000), UINT64_C(0x000024000), 3, 0, 0, {0, 0, 0, 0, 0}},
    {UINT64_C(0x0000f0000), UINT64_C(0x000010000), 3, 0, 0, {0, 0, 0, 0, 0}},
    {UINT64_C(0x000100000), UINT64_C(0x007f00000), 7, 0, 1, {0, 0, 0, 0, 0}},
    {UINT64_C(0x008100000), UINT64_C(0x0a8200000), 7, 0, 1, {0, 0, 0, 0, 0}},
    {UINT64_C(0x0b0300000), UINT64_C(0x000100000), 3, 0, 0, {0, 0, 0, 0, 0}},
    {UINT64_C(0x0b0500000), UINT64_C(0x017b00000), 7, 0, 1, {0, 0, 0, 0, 0}},
    {UINT64_C(0x0c8000000), UINT64_C(0x008000000), 3, 0, 0, {0, 0, 0, 0, 0}},
    {UINT64_C(0x0d0000000), UINT64_C(0x008000000), 1, 1, 0, {0, 0, 0, 0, 0}},
    {UINT64_C(0x0d8000000), UINT64_C(0x026d40000), 1, 0, 0, {0, 0, 0, 0, 0}},
    {UINT64_C(0x0fed45000), UINT64_C(0x0000bb000), 1, 0, 0, {0, 0, 0, 0, 0}},
    {UINT64_C(0x0fef00000), UINT64_C(0x001100000), 1, 0, 0, {0, 0, 0, 0, 0}},
    {UINT64_C(0x100000000), UINT64_C(0x100000000), 7, 0, 1, {0, 0, 0, 0, 0}},
    {UINT64_C(0x200010000), UINT64_C(0x23fff0000), 7, 0, 1, {0, 0, 0, 0, 0}}
};

static lapisid_svm_capability sources_capability;
static lapisid_memory_zones sources_zones;
static lapisid_mtrr_map sources_mtrr;
static lapisid_mtrr_map sources_apic_mtrr;
static lapisid_page_ledger sources_ledger;
static lapisid_page_record sources_records[NPT_TEST_RECORDS];
static lapisid_page_ledger sources_other_ledger;
static lapisid_page_record sources_other_records[NPT_TEST_RECORDS];
static lapisid_memory_descriptor sources_map[SOURCES_MAP_CAPACITY];
static uint32_t sources_map_count;
static lapisid_npt_device_cut sources_cuts[LAPISID_NPT_SOURCES_MAX_DEVICE_CUTS + 1u];
static uint32_t sources_cut_count;
static lapisid_npt_source_range sources_out[SOURCES_OUT_CAPACITY];
static lapisid_npt_region sources_regions[SOURCES_OUT_CAPACITY];
static uint32_t sources_region_count;

/* One storage, so that an output or the report can be placed over an
 * input or right after it. */
static union {
    lapisid_memory_descriptor descriptors[4];
    lapisid_npt_device_cut cuts[4];
    lapisid_npt_source_range sources[4];
    lapisid_npt_region regions[4];
    lapisid_npt_sources_report report;
    uint32_t words[8];
} sources_alias;

/* Device cut i becomes size bytes at base. */
static void sources_cut(uint32_t i, uint64_t base, uint64_t size)
{
    sources_cuts[i].base = base;
    sources_cuts[i].size = size;
}

static void sources_reset_map(void)
{
    memset(sources_map, 0, sizeof(sources_map));
    memcpy(sources_map, sources_map_fixture, sizeof(sources_map_fixture));
    sources_map_count = SOURCES_TEST_DESCRIPTORS;
}

static void sources_reset_regions(void)
{
    memset(sources_regions, 0, sizeof(sources_regions));
    memcpy(sources_regions, sources_expected_regions,
           sizeof(sources_expected_regions));
    sources_region_count = SOURCES_TEST_REGIONS;
}

/* Descriptor i of the working map becomes [start, end) of type. */
static void sources_set(uint32_t i, uint64_t start, uint64_t end, uint32_t type)
{
    sources_map[i].physical_start = start;
    sources_map[i].page_count = (end - start) / UINT64_C(0x1000);
    sources_map[i].type = type;
    sources_map[i].reserved = 0;
}

/* Inserts [start, end) of type before descriptor i. */
static void sources_insert(uint32_t i, uint64_t start, uint64_t end,
                           uint32_t type)
{
    memmove(&sources_map[i + 1u], &sources_map[i],
            sizeof(sources_map[0]) * (sources_map_count - i));
    ++sources_map_count;
    sources_set(i, start, end, type);
}

/* Fewer descriptors: the working map holds only the first count. */
static void sources_use(uint32_t count)
{
    memset(&sources_map[count], 0,
           sizeof(sources_map[0]) * (SOURCES_MAP_CAPACITY - count));
    sources_map_count = count;
}

/* The ledger with range A at 128 MBytes and range B of b_size bytes at
 * b_base, at width bits, for two LPs, with the SVM claims of the NPT
 * fixture for an SVM ledger. */
static int sources_ledger_at(lapisid_page_ledger *ledger,
                             lapisid_page_record *records,
                             lapisid_backend backend, uint32_t bits,
                             uint64_t b_base, uint64_t b_size)
{
    REQUIRE(npt_ledger_setup_ranges(ledger, records, backend, bits, 0, b_base,
            b_size) == LAPISID_STATUS_OK);
    REQUIRE(lapisid_page_ledger_audit(ledger) == LAPISID_STATUS_OK);
    return 0;
}

/* The fixture: the MTRR fixture's capability and map, its zones, the ledger
 * and the memory map; and the map with the local APIC page at C0000000h,
 * made UC by a 4-KByte variable range. */
static int sources_setup(void)
{
    REQUIRE(mtrr_fixture(MTRR_TEST_SYSCFG, &sources_capability) == 0);
    mtrr_pair4(UINT64_C(0xc0000000), UINT64_C(0x0000fffffffff800));
    mtrr_captures[0].apic_base = UINT64_C(0xc0000900);
    mtrr_captures[1].apic_base = UINT64_C(0xc0000800);
    REQUIRE(mtrr_build_is(&sources_capability, mtrr_runs_apic_range,
            MTRR_PAIRS(mtrr_runs_apic_range), UINT64_C(0xc0000000), 0) == 0);
    memcpy(&sources_apic_mtrr, &mtrr_test_map, sizeof(sources_apic_mtrr));
    mtrr_reset();
    REQUIRE(mtrr_build_is(&sources_capability, mtrr_runs_fixture,
            MTRR_TEST_RUNS, MTRR_TEST_APIC, 0) == 0);
    memcpy(&sources_mtrr, &mtrr_test_map, sizeof(sources_mtrr));
    zones_set(&sources_zones, ZONES_TEST_TOP_MEM, ZONES_TEST_TOP_MEM2, 48);
    REQUIRE(sources_ledger_at(&sources_ledger, sources_records,
            LAPISID_BACKEND_SVM, 48, SOURCES_LEDGER_B,
            SOURCES_LEDGER_B_SIZE) == 0);
    sources_reset_map();
    sources_reset_regions();
    memset(sources_cuts, 0, sizeof(sources_cuts));
    sources_cut_count = 0;
    return 0;
}

/* The launch test's evidence (test_vmcb_check_launch), made from one
 * capture set and kept in launch_data_good: the gate fixture's profile
 * and two-LP captures of the lab model with the MTRR fixture's SYSCFG,
 * plus MemEncryptionModEn when encryption is 1; the same captures with
 * FlushByAsid clear; the MTRR fixture's captures, with APIC_BASE.EXTD set
 * on both LPs when x2apic is 1; the firmware fixture's MP services list
 * and MADT for those captures; the memory map fixture, with no device cut;
 * and the ACPI snapshot of launch_acpi_fixture, whose MADT holds that MADT
 * list. capability and legacy are what the gate gives for the captures and
 * for the FlushByAsid ones (first flush 03h and 01h). launch_map and
 * launch_zones are the map lapisid_mtrr_map_build and the zones
 * lapisid_memory_zones_build give for them, the zones the memory map
 * fixture was written for. launch_data and both evidence records are reset
 * to it. */
static int launch_evidence_fixture(uint32_t encryption, uint32_t x2apic,
                                   lapisid_svm_capability *capability,
                                   lapisid_svm_capability *legacy)
{
    const uint64_t syscfg = MTRR_TEST_SYSCFG | (encryption != 0 ?
        LAPISID_SYSCFG_MEM_ENCRYPTION_MODE_EN : UINT64_C(0));
    lapisid_memory_zones zones;
    lapisid_memory_zones_report report;
    REQUIRE(LAUNCH_TEST_DESCRIPTORS == SOURCES_TEST_DESCRIPTORS &&
            LAUNCH_TEST_REGIONS == SOURCES_TEST_REGIONS);
    REQUIRE(npt_gate_capability(2, 0, syscfg, capability) == 0);
    REQUIRE(capability->npt_change_tlb_control == 0x03 &&
            capability->physical_address_bits == 48 &&
            capability->guest_physical_address_bits == 48);
    mtrr_reset();
    if (x2apic != 0) {
        mtrr_captures[0].apic_base |= LAPISID_APIC_BASE_EXTD;
        mtrr_captures[1].apic_base |= LAPISID_APIC_BASE_EXTD;
    }
    REQUIRE(mtrr_build_is(capability, mtrr_runs_fixture, MTRR_TEST_RUNS,
            MTRR_TEST_APIC, x2apic) == 0);
    memcpy(&launch_map, &mtrr_test_map, sizeof(launch_map));
    REQUIRE(lapisid_memory_zones_build(capability, svm_captures,
            mtrr_captures, 2, &launch_zones, &report) == LAPISID_STATUS_OK);
    zones_set(&zones, ZONES_TEST_TOP_MEM, ZONES_TEST_TOP_MEM2, 48);
    REQUIRE(memcmp(&launch_zones, &zones, sizeof(zones)) == 0);
    fw_test_lists(2);
    REQUIRE(fw_madt_count == 2);
    memset(&launch_data_good, 0, sizeof(launch_data_good));
    memcpy(&launch_data_good.profile, &svm_profile, sizeof(svm_profile));
    memcpy(launch_data_good.svm, svm_captures, sizeof(launch_data_good.svm));
    memcpy(launch_data_good.mtrr, mtrr_captures,
           sizeof(launch_data_good.mtrr));
    memcpy(launch_data_good.mp, fw_processors, sizeof(launch_data_good.mp));
    memcpy(launch_data_good.madt, fw_madt, sizeof(launch_data_good.madt));
    memcpy(launch_data_good.map, sources_map_fixture,
           sizeof(sources_map_fixture));
    svm_captures[0].svm_leaf.edx &= ~LAPISID_SVM_EDX_FLUSH_BY_ASID;
    svm_captures[1].svm_leaf.edx &= ~LAPISID_SVM_EDX_FLUSH_BY_ASID;
    REQUIRE(svm_gate_passes(2, legacy) == 0);
    REQUIRE(legacy->npt_change_tlb_control == 0x01);
    memcpy(launch_data_good.svm_legacy, svm_captures,
           sizeof(launch_data_good.svm_legacy));
    launch_evidence_reset();
    REQUIRE(launch_acpi_fixture() == 0);
    memcpy(&launch_data_good, &launch_data, sizeof(launch_data_good));
    launch_evidence_reset();
    return 0;
}

/* An SVM ledger for two LPs at the capability's effective width, with
 * range B at 8 GBytes, where the memory map fixture reserves it, and
 * LAUNCH_TEST_POOL table pages; a stale pool; and the space built for
 * capability from the region list of the memory map fixture
 * (lapisid_npt_sources_build for the fixture's zones and map, then
 * lapisid_npt_regions_build with the launch PAT: LAUNCH_TEST_TABLES
 * tables), which variant changes. Into a list that lapisid_npt_space_build
 * accepts but lapisid_npt_regions_check refuses: 1 joins the low MMIO's WC
 * and UC pieces (two MTRR types), 2 joins the pieces around the interrupt
 * range (the local APIC page mapped), 3 gives the WC piece PAT index 0
 * (host WB), 4 the UC piece PAT index 1 (host WC). Into one that the region
 * check accepts but lapisid_npt_sources_check refuses: 5 takes execute
 * from RAM region 7 (READ|WRITE, not audited), 6 leaves out the firmware
 * data below TOP_MEM, 7 joins the UC pieces around the TIS pages (the pages
 * mapped), 8 maps 256 MBytes of the MMIO zone from TOP_MEM2 on (UC, READ).
 * 9 classifies the memory map with the I/O APIC page as a device cut. */
static int launch_space_build(uint32_t variant,
                              const lapisid_svm_capability *capability)
{
    static const lapisid_npt_device_cut ioapic = {
        UINT64_C(0xfec00000), UINT64_C(0x1000)
    };
    lapisid_npt_sources_report report;
    uint32_t sources = 0;
    uint32_t count = 0;
    uint32_t tables = 0;
    REQUIRE(npt_ledger_setup_ranges(&npt_ledger, npt_records,
            LAPISID_BACKEND_SVM, capability->effective_physical_address_bits,
            LAUNCH_TEST_POOL, SOURCES_LEDGER_B, SOURCES_LEDGER_B_SIZE) ==
            LAPISID_STATUS_OK);
    npt_pool_setup();
    REQUIRE(lapisid_npt_sources_build(capability, &launch_zones, &launch_map,
            &npt_ledger, sources_map_fixture, SOURCES_TEST_DESCRIPTORS,
            &ioapic, variant == 9u ? 1u : 0u, sources_out,
            SOURCES_OUT_CAPACITY, &sources, &report) == LAPISID_STATUS_OK);
    memset(npt_regions, 0, sizeof(npt_regions));
    REQUIRE(lapisid_npt_regions_build(capability, &launch_map, launch_pat,
            sources_out, sources, npt_regions, LAPISID_NPT_MAX_REGIONS,
            &count) == LAPISID_STATUS_OK);
    if (variant != 9u) {
        REQUIRE(sources == SOURCES_TEST_RANGES &&
                count == LAUNCH_TEST_REGIONS &&
                memcmp(npt_regions, sources_expected_regions,
                       sizeof(sources_expected_regions)) == 0);
    } else {
        /* The UC low MMIO piece split around the page. */
        REQUIRE(count == LAUNCH_TEST_REGIONS + 1u &&
                npt_regions[12].base == UINT64_C(0xd8000000) &&
                npt_regions[12].size == UINT64_C(0x26c00000) &&
                npt_regions[13].base == UINT64_C(0xfec01000) &&
                npt_regions[13].size == UINT64_C(0x0013f000));
    }
    REQUIRE(lapisid_npt_space_required_tables(capability, &npt_ledger,
            npt_regions, count, &tables) == LAPISID_STATUS_OK &&
            tables == LAUNCH_TEST_TABLES);
    if (variant == 1u || variant == 2u || variant == 7u) {
        const uint32_t first = variant == 1u ? 11u : variant == 2u ? 13u : 12u;
        npt_regions[first].size = npt_regions[first + 1u].base +
            npt_regions[first + 1u].size - npt_regions[first].base;
        memmove(&npt_regions[first + 1u], &npt_regions[first + 2u],
                sizeof(npt_regions[0]) * (count - first - 2u));
        memset(&npt_regions[count - 1u], 0, sizeof(npt_regions[0]));
        --count;
    } else if (variant == 3u) {
        npt_regions[11].pat_index = 0;
    } else if (variant == 4u) {
        npt_regions[12].pat_index = 1;
    } else if (variant == 5u) {
        npt_regions[7].permissions = 3;
        npt_regions[7].writable_executable_audited = 0;
    } else if (variant == 6u) {
        memmove(&npt_regions[10], &npt_regions[11],
                sizeof(npt_regions[0]) * (count - 11u));
        memset(&npt_regions[count - 1u], 0, sizeof(npt_regions[0]));
        --count;
    } else if (variant == 8u) {
        npt_regions[count].base = ZONES_TEST_TOP_MEM2;
        npt_regions[count].size = UINT64_C(0x10000000);
        npt_regions[count].permissions = 1;
        ++count;
    }
    REQUIRE(lapisid_npt_space_build(capability, &npt_ledger, npt_regions,
            count, npt_pool, LAUNCH_TEST_POOL, &npt_test_space) ==
            LAPISID_STATUS_OK);
    REQUIRE(lapisid_npt_space_audit(&npt_test_space) == LAPISID_STATUS_OK);
    return 0;
}

/* Both: the evidence with the fixture's SYSCFG (no memory encryption, so
 * effective width 48) and the space of variant for its capability. */
static int launch_space_fixture(uint32_t variant, uint32_t x2apic,
                                lapisid_svm_capability *capability,
                                lapisid_svm_capability *legacy)
{
    REQUIRE(launch_evidence_fixture(0, x2apic, capability, legacy) == 0);
    REQUIRE(capability->effective_physical_address_bits == 48);
    return launch_space_build(variant, capability);
}

static int sources_bytes_are(const void *data, size_t size, unsigned char value)
{
    const unsigned char *bytes = (const unsigned char *)data;
    size_t i;
    for (i = 0; i < size; ++i) {
        if (bytes[i] != value)
            return 0;
    }
    return 1;
}

/* Build succeeds with the OK report and writes exactly expected_count
 * ranges (equal to expected unless it is NULL) and nothing after them, with
 * capacity entries offered; and again without a report. */
static int sources_build_is_at(const lapisid_svm_capability *capability,
    const lapisid_memory_zones *zones, const lapisid_mtrr_map *map,
    const lapisid_page_ledger *ledger, uint32_t capacity,
    const lapisid_npt_source_range *expected, uint32_t expected_count)
{
    lapisid_npt_sources_report report;
    uint32_t count = UINT32_C(0x5a5a);
    memset(sources_out, 0xa5, sizeof(sources_out));
    report.reason = (lapisid_npt_sources_reason)99;
    report.index = 0;
    REQUIRE(lapisid_npt_sources_build(capability, zones, map, ledger,
            sources_map, sources_map_count, sources_cuts, sources_cut_count,
            sources_out, capacity, &count,
            &report) == LAPISID_STATUS_OK);
    REQUIRE(report.reason == LAPISID_NPT_SOURCES_OK &&
            report.index == LAPISID_NPT_SOURCES_INDEX_NONE);
    REQUIRE(count == expected_count);
    REQUIRE(expected == (const lapisid_npt_source_range *)0 ||
            memcmp(sources_out, expected, sizeof(*expected) * count) == 0);
    REQUIRE(sources_bytes_are(&sources_out[count],
            sizeof(sources_out) - sizeof(sources_out[0]) * count, 0xa5));
    count = UINT32_C(0x5a5a);
    REQUIRE(lapisid_npt_sources_build(capability, zones, map, ledger,
            sources_map, sources_map_count, sources_cuts, sources_cut_count,
            sources_out, capacity, &count,
            (lapisid_npt_sources_report *)0) == LAPISID_STATUS_OK);
    REQUIRE(count == expected_count);
    return 0;
}

static int sources_build_is(const lapisid_npt_source_range *expected,
                            uint32_t expected_count)
{
    return sources_build_is_at(&sources_capability, &sources_zones,
        &sources_mtrr, &sources_ledger, LAPISID_NPT_MAX_REGIONS, expected,
        expected_count);
}

/* Build fails with status, reason and index, with and without a report,
 * and writes neither the sources nor the count. */
static int sources_build_fails_at(const lapisid_svm_capability *capability,
    const lapisid_memory_zones *zones, const lapisid_mtrr_map *map,
    const lapisid_page_ledger *ledger, uint32_t capacity,
    lapisid_status status, lapisid_npt_sources_reason reason, uint32_t index)
{
    lapisid_npt_sources_report report;
    uint32_t count = UINT32_C(0x5a5a);
    memset(sources_out, 0x5a, sizeof(sources_out));
    report.reason = (lapisid_npt_sources_reason)99;
    report.index = UINT32_C(0x1234);
    REQUIRE(lapisid_npt_sources_build(capability, zones, map, ledger,
            sources_map, sources_map_count, sources_cuts, sources_cut_count,
            sources_out, capacity, &count,
            &report) == status);
    REQUIRE(report.reason == reason && report.index == index);
    REQUIRE(count == UINT32_C(0x5a5a));
    REQUIRE(sources_bytes_are(sources_out, sizeof(sources_out), 0x5a));
    REQUIRE(lapisid_npt_sources_build(capability, zones, map, ledger,
            sources_map, sources_map_count, sources_cuts, sources_cut_count,
            sources_out, capacity, &count,
            (lapisid_npt_sources_report *)0) == status);
    REQUIRE(count == UINT32_C(0x5a5a));
    REQUIRE(sources_bytes_are(sources_out, sizeof(sources_out), 0x5a));
    return 0;
}

/* Check returns status, reason and index, with and without a report. */
static int sources_check_is_at(const lapisid_svm_capability *capability,
    const lapisid_memory_zones *zones, const lapisid_mtrr_map *map,
    const lapisid_page_ledger *ledger, const lapisid_npt_region *regions,
    uint32_t region_count, lapisid_status status,
    lapisid_npt_sources_reason reason, uint32_t index)
{
    lapisid_npt_sources_report report;
    report.reason = (lapisid_npt_sources_reason)99;
    report.index = UINT32_C(0x1234);
    REQUIRE(lapisid_npt_sources_check(capability, zones, map, ledger,
            sources_map, sources_map_count, sources_cuts, sources_cut_count,
            regions, region_count, &report) == status);
    REQUIRE(report.reason == reason && report.index == index);
    REQUIRE(lapisid_npt_sources_check(capability, zones, map, ledger,
            sources_map, sources_map_count, sources_cuts, sources_cut_count,
            regions, region_count, (lapisid_npt_sources_report *)0) ==
            status);
    return 0;
}

static int sources_check_is(lapisid_status status,
                            lapisid_npt_sources_reason reason, uint32_t index)
{
    return sources_check_is_at(&sources_capability, &sources_zones,
        &sources_mtrr, &sources_ledger, sources_regions, sources_region_count,
        status, reason, index);
}

/* Build and check both refuse the working map with the fixture's other
 * inputs; check gets the fixture's regions. */
static int sources_both_refuse(lapisid_status status,
                               lapisid_npt_sources_reason reason,
                               uint32_t index)
{
    REQUIRE(sources_build_fails_at(&sources_capability, &sources_zones,
            &sources_mtrr, &sources_ledger, LAPISID_NPT_MAX_REGIONS, status,
            reason, index) == 0);
    sources_reset_regions();
    REQUIRE(sources_check_is(status, reason, index) == 0);
    return 0;
}

/* The fixture's map with one change is refused as AUDIT_REQUIRED. */
#define SOURCES_AUDIT(change, reason, index) do { \
    sources_reset_map(); \
    change; \
    REQUIRE(sources_both_refuse(LAPISID_STATUS_AUDIT_REQUIRED, reason, \
            index) == 0); \
} while (0)

/* The fixture's map with one change is malformed (INVALID_ARGUMENT). */
#define SOURCES_INVALID(change, reason, index) do { \
    sources_reset_map(); \
    change; \
    REQUIRE(sources_both_refuse(LAPISID_STATUS_INVALID_ARGUMENT, reason, \
            index) == 0); \
} while (0)

/* The fixture's map with one change still builds, to count ranges. */
#define SOURCES_ACCEPTS(change, count) do { \
    sources_reset_map(); \
    change; \
    REQUIRE(sources_build_is((const lapisid_npt_source_range *)0, count) == 0); \
} while (0)

static int sources_range_is(uint32_t i, uint64_t base, uint64_t size,
                            uint8_t permissions, uint8_t audited)
{
    REQUIRE(sources_out[i].base == base && sources_out[i].size == size &&
            sources_out[i].permissions == permissions &&
            sources_out[i].writable_executable_audited == audited &&
            sources_bytes_are(sources_out[i].reserved,
                              sizeof(sources_out[i].reserved), 0));
    return 0;
}

static int test_npt_sources_build(void)
{
    static lapisid_svm_capability capability_before;
    static lapisid_memory_zones zones_before;
    static lapisid_mtrr_map map_before;
    static lapisid_page_ledger ledger_before;
    static lapisid_page_record records_before[NPT_TEST_RECORDS];
    static lapisid_memory_descriptor map_copy[SOURCES_TEST_DESCRIPTORS + 1u];
    static lapisid_npt_source_range expected[SOURCES_TEST_RANGES];
    static const uint32_t ram_types[] = {
        LAPISID_EFI_LOADER_CODE, LAPISID_EFI_LOADER_DATA,
        LAPISID_EFI_BOOT_SERVICES_CODE, LAPISID_EFI_BOOT_SERVICES_DATA,
        LAPISID_EFI_RUNTIME_SERVICES_CODE, LAPISID_EFI_RUNTIME_SERVICES_DATA,
        LAPISID_EFI_CONVENTIONAL_MEMORY, LAPISID_EFI_ACPI_RECLAIM_MEMORY
    };
    lapisid_protected_range ranges[LAPISID_MAX_PROTECTED_RANGES];
    uint32_t count = 0;
    uint32_t i;
    REQUIRE(sizeof(lapisid_memory_descriptor) == 24 &&
            sizeof(lapisid_npt_sources_report) == 8);
    REQUIRE(LAPISID_EFI_UNACCEPTED_MEMORY_TYPE == 15u &&
            LAPISID_EFI_MEMORY_MAPPED_IO == 11u &&
            LAPISID_EFI_ACPI_MEMORY_NVS == 10u &&
            LAPISID_EFI_UNUSABLE_MEMORY == 8u &&
            LAPISID_EFI_RESERVED_MEMORY_TYPE == 0u);
    REQUIRE(sources_setup() == 0);

    /* The fixture, inputs unchanged. */
    memcpy(&capability_before, &sources_capability, sizeof(capability_before));
    memcpy(&zones_before, &sources_zones, sizeof(zones_before));
    memcpy(&map_before, &sources_mtrr, sizeof(map_before));
    memcpy(&ledger_before, &sources_ledger, sizeof(ledger_before));
    memcpy(records_before, sources_records, sizeof(records_before));
    memcpy(map_copy, sources_map, sizeof(map_copy));
    REQUIRE(sources_build_is(sources_expected, SOURCES_TEST_RANGES) == 0);
    REQUIRE(memcmp(&capability_before, &sources_capability,
                   sizeof(capability_before)) == 0);
    REQUIRE(memcmp(&zones_before, &sources_zones, sizeof(zones_before)) == 0);
    REQUIRE(memcmp(&map_before, &sources_mtrr, sizeof(map_before)) == 0);
    REQUIRE(memcmp(&ledger_before, &sources_ledger, sizeof(ledger_before)) == 0);
    REQUIRE(memcmp(records_before, sources_records, sizeof(records_before)) == 0);
    REQUIRE(memcmp(map_copy, sources_map, sizeof(map_copy)) == 0);

    /* lapisid_npt_regions_build takes them and makes the regions. */
    memset(sources_regions, 0x5a, sizeof(sources_regions));
    REQUIRE(lapisid_npt_regions_build(&sources_capability, &sources_mtrr,
            LAPISID_NPT_HOST_PAT_EXAMPLE, sources_out, SOURCES_TEST_RANGES,
            sources_regions, SOURCES_OUT_CAPACITY, &count) == LAPISID_STATUS_OK);
    REQUIRE(count == SOURCES_TEST_REGIONS &&
            memcmp(sources_regions, sources_expected_regions,
                   sizeof(sources_expected_regions)) == 0);

    /* Capacity: exactly the count, one less, none. */
    REQUIRE(sources_build_is_at(&sources_capability, &sources_zones,
            &sources_mtrr, &sources_ledger, SOURCES_TEST_RANGES,
            sources_expected, SOURCES_TEST_RANGES) == 0);
    REQUIRE(sources_build_fails_at(&sources_capability, &sources_zones,
            &sources_mtrr, &sources_ledger, SOURCES_TEST_RANGES - 1u,
            LAPISID_STATUS_UNSUPPORTED, LAPISID_NPT_SOURCES_TOO_MANY_RANGES,
            LAPISID_NPT_SOURCES_INDEX_NONE) == 0);
    REQUIRE(sources_build_fails_at(&sources_capability, &sources_zones,
            &sources_mtrr, &sources_ledger, 0, LAPISID_STATUS_UNSUPPORTED,
            LAPISID_NPT_SOURCES_TOO_MANY_RANGES,
            LAPISID_NPT_SOURCES_INDEX_NONE) == 0);

    /* Every RAM type is RAM; ReservedMemoryType in the DRAM zone is
     * firmware data like ACPIMemoryNVS; MemoryMappedIO below 1 MByte is
     * legacy like ReservedMemoryType there. */
    for (i = 0; i < sizeof(ram_types) / sizeof(ram_types[0]); ++i) {
        sources_reset_map();
        sources_map[7].type = ram_types[i];
        sources_map[13].type = ram_types[i];
        sources_map[21].type = ram_types[i];
        REQUIRE(sources_build_is(sources_expected, SOURCES_TEST_RANGES) == 0);
    }
    sources_reset_map();
    sources_map[11].type = SRC_RES;
    sources_map[14].type = SRC_NVS;
    REQUIRE(sources_build_is(sources_expected, SOURCES_TEST_RANGES) == 0);
    sources_reset_map();
    sources_map[1].type = SRC_MMIO;
    sources_map[2].type = SRC_MMIO;
    REQUIRE(sources_build_is(sources_expected, SOURCES_TEST_RANGES) == 0);
    /* MemoryMappedIO and ReservedMemoryType in the MMIO zone below 4
     * GBytes, and undescribed bytes there, are all low MMIO. */
    sources_reset_map();
    sources_map[15].type = SRC_MMIO;
    sources_map[16].type = SRC_RES;
    sources_map[18].type = SRC_MMIO;
    sources_map[20].type = SRC_RES;
    REQUIRE(sources_build_is(sources_expected, SOURCES_TEST_RANGES) == 0);
    sources_reset_map();
    memmove(&sources_map[15], &sources_map[21], sizeof(sources_map[0]) * 3u);
    sources_use(18);
    REQUIRE(sources_build_is(sources_expected, SOURCES_TEST_RANGES) == 0);

    /* UnusableMemory is cut out wherever it lies: below 1 MByte, in the
     * MMIO zone below and above 4 GBytes, and in the DRAM zone above 4
     * GBytes. */
    memcpy(expected, sources_expected, sizeof(expected));
    expected[1].base = UINT64_C(0xa0000);
    expected[1].size = UINT64_C(0x60000);
    SOURCES_ACCEPTS(sources_map[1].type = SRC_UNUSABLE, SOURCES_TEST_RANGES);
    REQUIRE(memcmp(sources_out, expected, sizeof(expected)) == 0);
    SOURCES_ACCEPTS(sources_set(15, UINT64_C(0xe0000000),
            UINT64_C(0xf0000000), SRC_UNUSABLE), SOURCES_TEST_RANGES + 1u);
    REQUIRE(memcmp(sources_out, sources_expected,
                   sizeof(sources_expected[0]) * 7u) == 0);
    REQUIRE(sources_range_is(7, UINT64_C(0xd0000000), UINT64_C(0x10000000),
            1, 0) == 0);
    REQUIRE(sources_range_is(8, UINT64_C(0xf0000000), UINT64_C(0x0ed40000),
            1, 0) == 0);
    REQUIRE(memcmp(&sources_out[9], &sources_expected[8],
                   sizeof(sources_expected[0]) * 4u) == 0);
    SOURCES_ACCEPTS((sources_set(SOURCES_TEST_DESCRIPTORS,
            UINT64_C(0x440000000), UINT64_C(0x440001000), SRC_UNUSABLE),
            sources_map_count = SOURCES_TEST_DESCRIPTORS + 1u),
            SOURCES_TEST_RANGES);
    REQUIRE(memcmp(sources_out, sources_expected, sizeof(sources_expected)) == 0);
    sources_reset_map();
    sources_set(21, UINT64_C(0x100000000), UINT64_C(0x1ffff0000), SRC_CONV);
    sources_insert(22, UINT64_C(0x1ffff0000), UINT64_C(0x200000000),
                   SRC_UNUSABLE);
    memcpy(expected, sources_expected, sizeof(expected));
    expected[10].size = UINT64_C(0xffff0000);
    REQUIRE(sources_build_is(expected, SOURCES_TEST_RANGES) == 0);

    /* Undescribed bytes of the DRAM zone from 1 MByte up are not present;
     * a gap below the first descriptor is legacy. */
    sources_reset_map();
    sources_set(13, UINT64_C(0xb0500000), UINT64_C(0xc7fff000), SRC_CONV);
    memcpy(expected, sources_expected, sizeof(expected));
    expected[5].size = UINT64_C(0x17aff000);
    REQUIRE(sources_build_is(expected, SOURCES_TEST_RANGES) == 0);
    sources_reset_map();
    sources_set(0, UINT64_C(0x1000), UINT64_C(0x9f000), SRC_CONV);
    REQUIRE(sources_build_is((const lapisid_npt_source_range *)0,
            SOURCES_TEST_RANGES + 1u) == 0);
    REQUIRE(sources_range_is(0, 0, UINT64_C(0x1000), 3, 0) == 0);
    REQUIRE(sources_range_is(1, UINT64_C(0x1000), UINT64_C(0x9e000), 7, 1) == 0);
    REQUIRE(memcmp(&sources_out[2], &sources_expected[1],
                   sizeof(sources_expected[0]) * 11u) == 0);
    /* An undescribed gap across 1 MByte: legacy below, not present above. */
    sources_reset_map();
    sources_set(2, UINT64_C(0xe0000), UINT64_C(0xf0000), SRC_RES);
    sources_set(3, UINT64_C(0x101000), UINT64_C(0x8000000), SRC_CONV);
    memcpy(expected, sources_expected, sizeof(expected));
    expected[2].base = UINT64_C(0x101000);
    expected[2].size = UINT64_C(0x7eff000);
    REQUIRE(sources_build_is(expected, SOURCES_TEST_RANGES) == 0);

    /* A descriptor across a zone boundary is classified on both sides:
     * ReservedMemoryType across TOP_MEM is firmware data, then low MMIO. */
    sources_reset_map();
    sources_set(14, UINT64_C(0xc8000000), UINT64_C(0xd8000000), SRC_RES);
    REQUIRE(sources_build_is(sources_expected, SOURCES_TEST_RANGES) == 0);

    /* Ledger range B covered by two adjacent ReservedMemoryType
     * descriptors. */
    sources_reset_map();
    sources_set(22, UINT64_C(0x200000000), UINT64_C(0x200008000), SRC_RES);
    sources_insert(23, UINT64_C(0x200008000), UINT64_C(0x200010000), SRC_RES);
    REQUIRE(sources_build_is(sources_expected, SOURCES_TEST_RANGES) == 0);

    /* The local APIC page wherever the map has it: at C0000000h inside a
     * ReservedMemoryType descriptor, it is cut out there, and FEE00000h is
     * still cut as the interrupt range. */
    sources_reset_map();
    sources_set(13, UINT64_C(0xb0500000), UINT64_C(0xc0000000), SRC_CONV);
    sources_insert(14, UINT64_C(0xc0000000), UINT64_C(0xc8000000), SRC_RES);
    REQUIRE(sources_build_is_at(&sources_capability, &sources_zones,
            &sources_apic_mtrr, &sources_ledger, LAPISID_NPT_MAX_REGIONS,
            (const lapisid_npt_source_range *)0, SOURCES_TEST_RANGES) == 0);
    REQUIRE(memcmp(sources_out, sources_expected,
                   sizeof(sources_expected[0]) * 5u) == 0);
    REQUIRE(sources_range_is(5, UINT64_C(0xb0500000), UINT64_C(0x0fb00000),
            7, 1) == 0);
    REQUIRE(sources_range_is(6, UINT64_C(0xc0001000), UINT64_C(0x0ffff000),
            3, 0) == 0);
    REQUIRE(memcmp(&sources_out[7], &sources_expected[7],
                   sizeof(sources_expected[0]) * 5u) == 0);

    /* No DRAM above 4 GBytes: the MMIO zone runs from TOP_MEM to the top,
     * and only its part below 4 GBytes is low MMIO, whether a
     * ReservedMemoryType descriptor ends at 4 GBytes or no descriptor
     * reaches it. ReservedMemoryType or MemoryMappedIO may not cross it. */
    zones_set(&sources_zones, ZONES_TEST_TOP_MEM, ZONES_4G, 48);
    REQUIRE(sources_ledger_at(&sources_other_ledger, sources_other_records,
            LAPISID_BACKEND_SVM, 48, UINT64_C(0x10000000),
            SOURCES_LEDGER_B_SIZE) == 0);
    sources_reset_map();
    sources_set(7, UINT64_C(0x09100000), UINT64_C(0x10000000), SRC_CONV);
    sources_insert(8, UINT64_C(0x10000000), UINT64_C(0x10010000), SRC_RES);
    sources_insert(9, UINT64_C(0x10010000), UINT64_C(0xb0000000), SRC_CONV);
    sources_set(20, UINT64_C(0xff000000), UINT64_C(0xfffff000), SRC_MMIO);
    sources_set(21, UINT64_C(0xfffff000), UINT64_C(0x100000000), SRC_RES);
    sources_use(22);
    REQUIRE(sources_build_is_at(&sources_capability, &sources_zones,
            &sources_mtrr, &sources_other_ledger, LAPISID_NPT_MAX_REGIONS,
            (const lapisid_npt_source_range *)0, 11) == 0);
    REQUIRE(memcmp(sources_out, sources_expected,
                   sizeof(sources_expected[0]) * 3u) == 0);
    REQUIRE(sources_range_is(3, UINT64_C(0x08100000), UINT64_C(0x07f00000),
            7, 1) == 0);
    REQUIRE(sources_range_is(4, UINT64_C(0x10010000), UINT64_C(0xa02f0000),
            7, 1) == 0);
    REQUIRE(memcmp(&sources_out[5], &sources_expected[4],
                   sizeof(sources_expected[0]) * 6u) == 0);
    memcpy(expected, sources_out, sizeof(sources_out[0]) * 11u);
    sources_use(21);
    REQUIRE(sources_build_is_at(&sources_capability, &sources_zones,
            &sources_mtrr, &sources_other_ledger, LAPISID_NPT_MAX_REGIONS,
            expected, 11) == 0);
    for (i = 0; i < 2u; ++i) {
        sources_set(21, UINT64_C(0xfffff000), UINT64_C(0x100001000),
                    i == 0 ? SRC_RES : SRC_MMIO);
        sources_map_count = 22;
        REQUIRE(sources_build_fails_at(&sources_capability, &sources_zones,
                &sources_mtrr, &sources_other_ledger, LAPISID_NPT_MAX_REGIONS,
                LAPISID_STATUS_AUDIT_REQUIRED,
                LAPISID_NPT_SOURCES_MMIO_UNCLASSIFIED, 21) == 0);
    }
    zones_set(&sources_zones, ZONES_TEST_TOP_MEM, ZONES_TEST_TOP_MEM2, 48);

    /* A ledger of LAPISID_MAX_PROTECTED_RANGES one-page ranges, every 64
     * KBytes in the ReservedMemoryType descriptor of range A: all of them
     * and the three fixed ranges are cut, the rest of that descriptor and
     * the one at 8 GBytes are firmware data. */
    for (i = 0; i < LAPISID_MAX_PROTECTED_RANGES; ++i) {
        ranges[i].base = SOURCES_LEDGER_A + UINT64_C(0x10000) * i;
        ranges[i].size = UINT64_C(0x1000);
    }
    memset(&sources_other_ledger, 0, sizeof(sources_other_ledger));
    REQUIRE(lapisid_page_ledger_initialize(ranges,
            LAPISID_MAX_PROTECTED_RANGES, LAPISID_BACKEND_SVM, 48, 2,
            sources_other_records, NPT_TEST_RECORDS,
            &sources_other_ledger) == LAPISID_STATUS_OK);
    sources_reset_map();
    REQUIRE(sources_build_is_at(&sources_capability, &sources_zones,
            &sources_mtrr, &sources_other_ledger, LAPISID_NPT_MAX_REGIONS,
            (const lapisid_npt_source_range *)0,
            SOURCES_TEST_RANGES + LAPISID_MAX_PROTECTED_RANGES + 1u) == 0);
    REQUIRE(memcmp(sources_out, sources_expected,
                   sizeof(sources_expected[0]) * 3u) == 0);
    for (i = 0; i < LAPISID_MAX_PROTECTED_RANGES; ++i)
        REQUIRE(sources_range_is(3u + i,
                SOURCES_LEDGER_A + UINT64_C(0x10000) * i + UINT64_C(0x1000),
                UINT64_C(0xf000), 3, 0) == 0);
    REQUIRE(memcmp(&sources_out[19], &sources_expected[3],
                   sizeof(sources_expected[0]) * 7u) == 0);
    REQUIRE(sources_range_is(26, UINT64_C(0x100000000), UINT64_C(0x100000000),
            7, 1) == 0);
    REQUIRE(sources_range_is(27, SOURCES_LEDGER_B, SOURCES_LEDGER_B_SIZE,
            3, 0) == 0);
    REQUIRE(memcmp(&sources_out[28], &sources_expected[11],
                   sizeof(sources_expected[0])) == 0);

    /* Inputs stay unchanged on failure too. */
    sources_reset_map();
    sources_map[12].type = 99;
    memcpy(map_copy, sources_map, sizeof(map_copy));
    REQUIRE(sources_build_fails_at(&sources_capability, &sources_zones,
            &sources_mtrr, &sources_ledger, LAPISID_NPT_MAX_REGIONS,
            LAPISID_STATUS_AUDIT_REQUIRED, LAPISID_NPT_SOURCES_TYPE_REFUSED,
            12) == 0);
    REQUIRE(memcmp(map_copy, sources_map, sizeof(map_copy)) == 0 &&
            memcmp(&map_before, &sources_mtrr, sizeof(map_before)) == 0 &&
            memcmp(&ledger_before, &sources_ledger, sizeof(ledger_before)) == 0 &&
            memcmp(records_before, sources_records, sizeof(records_before)) == 0);
    return 0;
}

/* Every argument, input and binding refusal, in order. */
static int test_npt_sources_arguments(void)
{
    static lapisid_svm_capability capability;
    static lapisid_memory_zones zones;
    static lapisid_mtrr_map map;
    static lapisid_page_ledger ledger;
    lapisid_npt_sources_report report;
    lapisid_protected_range ranges[2];
    uint32_t count = UINT32_C(0x5a5a);
    uint32_t i;
    REQUIRE(sources_setup() == 0);

    /* NULL pointers, one at a time, with the report; NULL device cuts count
     * only with a nonzero count. */
    for (i = 0; i < 8u; ++i) {
        report.reason = (lapisid_npt_sources_reason)99;
        report.index = 0;
        REQUIRE(lapisid_npt_sources_build(
            i == 0 ? (const lapisid_svm_capability *)0 : &sources_capability,
            i == 1 ? (const lapisid_memory_zones *)0 : &sources_zones,
            i == 2 ? (const lapisid_mtrr_map *)0 : &sources_mtrr,
            i == 3 ? (const lapisid_page_ledger *)0 : &sources_ledger,
            i == 4 ? (const lapisid_memory_descriptor *)0 : sources_map,
            sources_map_count,
            i == 7 ? (const lapisid_npt_device_cut *)0 : sources_cuts,
            i == 7 ? 1u : 0u,
            i == 5 ? (lapisid_npt_source_range *)0 : sources_out,
            LAPISID_NPT_MAX_REGIONS, i == 6 ? (uint32_t *)0 : &count,
            &report) == LAPISID_STATUS_INVALID_ARGUMENT);
        REQUIRE(report.reason == LAPISID_NPT_SOURCES_INVALID_ARGUMENT &&
                report.index == LAPISID_NPT_SOURCES_INDEX_NONE &&
                count == UINT32_C(0x5a5a));
    }
    for (i = 0; i < 7u; ++i) {
        report.reason = (lapisid_npt_sources_reason)99;
        report.index = 0;
        REQUIRE(lapisid_npt_sources_check(
            i == 0 ? (const lapisid_svm_capability *)0 : &sources_capability,
            i == 1 ? (const lapisid_memory_zones *)0 : &sources_zones,
            i == 2 ? (const lapisid_mtrr_map *)0 : &sources_mtrr,
            i == 3 ? (const lapisid_page_ledger *)0 : &sources_ledger,
            i == 4 ? (const lapisid_memory_descriptor *)0 : sources_map,
            sources_map_count,
            i == 6 ? (const lapisid_npt_device_cut *)0 : sources_cuts,
            i == 6 ? 1u : 0u,
            i == 5 ? (const lapisid_npt_region *)0 : sources_regions,
            sources_region_count, &report) ==
            LAPISID_STATUS_INVALID_ARGUMENT);
        REQUIRE(report.reason == LAPISID_NPT_SOURCES_INVALID_ARGUMENT &&
                report.index == LAPISID_NPT_SOURCES_INDEX_NONE);
    }
    REQUIRE(lapisid_npt_sources_build(&sources_capability, &sources_zones,
            &sources_mtrr, &sources_ledger, sources_map, sources_map_count,
            (const lapisid_npt_device_cut *)0, 0, sources_out,
            LAPISID_NPT_MAX_REGIONS, &count, &report) == LAPISID_STATUS_OK);
    REQUIRE(count == SOURCES_TEST_RANGES &&
            memcmp(sources_out, sources_expected, sizeof(sources_expected)) == 0);
    REQUIRE(lapisid_npt_sources_check(&sources_capability, &sources_zones,
            &sources_mtrr, &sources_ledger, sources_map, sources_map_count,
            (const lapisid_npt_device_cut *)0, 0, sources_regions,
            sources_region_count, &report) == LAPISID_STATUS_OK);
    count = UINT32_C(0x5a5a);
    /* The report over the capability is found before a NULL input. */
    memcpy(&capability, &sources_capability, sizeof(capability));
    REQUIRE(lapisid_npt_sources_build(&sources_capability,
            (const lapisid_memory_zones *)0, &sources_mtrr, &sources_ledger,
            sources_map, sources_map_count, sources_cuts, sources_cut_count,
            sources_out, LAPISID_NPT_MAX_REGIONS, &count,
            (lapisid_npt_sources_report *)(void *)&sources_capability) ==
            LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(memcmp(&capability, &sources_capability, sizeof(capability)) == 0);
    REQUIRE(lapisid_npt_sources_check(&sources_capability,
            (const lapisid_memory_zones *)0, &sources_mtrr, &sources_ledger,
            sources_map, sources_map_count, sources_cuts, sources_cut_count,
            sources_regions, sources_region_count,
            (lapisid_npt_sources_report *)(void *)&sources_capability) ==
            LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(memcmp(&capability, &sources_capability, sizeof(capability)) == 0);

    /* The capability, then the width of the nested space: A = 33 is too
     * narrow; at A = 34 the fixture's last descriptor lies beyond it. */
    memcpy(&capability, &sources_capability, sizeof(capability));
    capability.asid_count = 1;
    REQUIRE(sources_build_fails_at(&capability, &sources_zones, &sources_mtrr,
            &sources_ledger, LAPISID_NPT_MAX_REGIONS,
            LAPISID_STATUS_UNSUPPORTED, LAPISID_NPT_SOURCES_CAPABILITY_INVALID,
            LAPISID_NPT_SOURCES_INDEX_NONE) == 0);
    REQUIRE(sources_check_is_at(&capability, &sources_zones, &sources_mtrr,
            &sources_ledger, sources_regions, sources_region_count,
            LAPISID_STATUS_UNSUPPORTED, LAPISID_NPT_SOURCES_CAPABILITY_INVALID,
            LAPISID_NPT_SOURCES_INDEX_NONE) == 0);
    /* ... before the counts. */
    sources_map_count = 0;
    sources_cut_count = LAPISID_NPT_SOURCES_MAX_DEVICE_CUTS + 1u;
    REQUIRE(sources_build_fails_at(&capability, &sources_zones, &sources_mtrr,
            &sources_ledger, LAPISID_NPT_MAX_REGIONS,
            LAPISID_STATUS_UNSUPPORTED, LAPISID_NPT_SOURCES_CAPABILITY_INVALID,
            LAPISID_NPT_SOURCES_INDEX_NONE) == 0);
    REQUIRE(sources_check_is_at(&capability, &sources_zones, &sources_mtrr,
            &sources_ledger, sources_regions, sources_region_count,
            LAPISID_STATUS_UNSUPPORTED, LAPISID_NPT_SOURCES_CAPABILITY_INVALID,
            LAPISID_NPT_SOURCES_INDEX_NONE) == 0);
    sources_reset_map();
    sources_cut_count = 0;
    memcpy(&capability, &sources_capability, sizeof(capability));
    capability.guest_physical_address_bits = 33;
    REQUIRE(lapisid_svm_capability_check(&capability) == LAPISID_STATUS_OK);
    REQUIRE(sources_build_fails_at(&capability, &sources_zones, &sources_mtrr,
            &sources_ledger, LAPISID_NPT_MAX_REGIONS,
            LAPISID_STATUS_UNSUPPORTED, LAPISID_NPT_SOURCES_SPACE_TOO_NARROW,
            LAPISID_NPT_SOURCES_INDEX_NONE) == 0);
    REQUIRE(sources_check_is_at(&capability, &sources_zones, &sources_mtrr,
            &sources_ledger, sources_regions, sources_region_count,
            LAPISID_STATUS_UNSUPPORTED, LAPISID_NPT_SOURCES_SPACE_TOO_NARROW,
            LAPISID_NPT_SOURCES_INDEX_NONE) == 0);
    capability.guest_physical_address_bits = 34;
    REQUIRE(sources_build_fails_at(&capability, &sources_zones, &sources_mtrr,
            &sources_ledger, LAPISID_NPT_MAX_REGIONS,
            LAPISID_STATUS_AUDIT_REQUIRED, LAPISID_NPT_SOURCES_BEYOND_SPACE,
            SOURCES_TEST_DESCRIPTORS - 1u) == 0);

    /* Zones, map and ledger that fail their own checks, in that order. */
    memcpy(&zones, &sources_zones, sizeof(zones));
    zones.built = 0;
    memcpy(&map, &sources_mtrr, sizeof(map));
    map.built = 0;
    memcpy(&ledger, &sources_ledger, sizeof(ledger));
    ledger.initialized = 0;
    REQUIRE(sources_build_fails_at(&sources_capability, &zones, &map,
            &ledger, LAPISID_NPT_MAX_REGIONS,
            LAPISID_STATUS_INVALID_ARGUMENT, LAPISID_NPT_SOURCES_ZONES_INVALID,
            LAPISID_NPT_SOURCES_INDEX_NONE) == 0);
    REQUIRE(sources_build_fails_at(&sources_capability, &sources_zones, &map,
            &ledger, LAPISID_NPT_MAX_REGIONS, LAPISID_STATUS_INVALID_ARGUMENT,
            LAPISID_NPT_SOURCES_MAP_INVALID,
            LAPISID_NPT_SOURCES_INDEX_NONE) == 0);
    REQUIRE(sources_build_fails_at(&sources_capability, &sources_zones,
            &sources_mtrr, &ledger, LAPISID_NPT_MAX_REGIONS,
            LAPISID_STATUS_INVALID_ARGUMENT, LAPISID_NPT_SOURCES_LEDGER_INVALID,
            LAPISID_NPT_SOURCES_INDEX_NONE) == 0);
    REQUIRE(sources_check_is_at(&sources_capability, &zones, &map, &ledger,
            sources_regions, sources_region_count,
            LAPISID_STATUS_INVALID_ARGUMENT, LAPISID_NPT_SOURCES_ZONES_INVALID,
            LAPISID_NPT_SOURCES_INDEX_NONE) == 0);
    REQUIRE(sources_check_is_at(&sources_capability, &sources_zones, &map,
            &ledger, sources_regions, sources_region_count,
            LAPISID_STATUS_INVALID_ARGUMENT, LAPISID_NPT_SOURCES_MAP_INVALID,
            LAPISID_NPT_SOURCES_INDEX_NONE) == 0);
    REQUIRE(sources_check_is_at(&sources_capability, &sources_zones,
            &sources_mtrr, &ledger, sources_regions, sources_region_count,
            LAPISID_STATUS_INVALID_ARGUMENT, LAPISID_NPT_SOURCES_LEDGER_INVALID,
            LAPISID_NPT_SOURCES_INDEX_NONE) == 0);
    /* A malformed record: the ledger audit's own status. */
    memcpy(&ledger, &sources_ledger, sizeof(ledger));
    memcpy(sources_other_records, sources_records, sizeof(sources_other_records));
    ledger.records = sources_other_records;
    sources_other_records[3].owner = 99;
    REQUIRE(sources_build_fails_at(&sources_capability, &sources_zones,
            &sources_mtrr, &ledger, LAPISID_NPT_MAX_REGIONS,
            LAPISID_STATUS_AUDIT_REQUIRED, LAPISID_NPT_SOURCES_LEDGER_INVALID,
            LAPISID_NPT_SOURCES_INDEX_NONE) == 0);

    /* Bound to another capability: each binding field alone. */
    zones_set(&zones, ZONES_TEST_TOP_MEM, ZONES_TEST_TOP_MEM2, 48);
    zones.logical_processor_count = 3;
    REQUIRE(lapisid_memory_zones_check(&zones) == LAPISID_STATUS_OK);
    REQUIRE(sources_build_fails_at(&sources_capability, &zones, &sources_mtrr,
            &sources_ledger, LAPISID_NPT_MAX_REGIONS,
            LAPISID_STATUS_AUDIT_REQUIRED, LAPISID_NPT_SOURCES_NOT_BOUND,
            LAPISID_NPT_SOURCES_INDEX_NONE) == 0);
    zones_set(&zones, ZONES_TEST_TOP_MEM, ZONES_TEST_TOP_MEM2, 47);
    REQUIRE(lapisid_memory_zones_check(&zones) == LAPISID_STATUS_OK);
    REQUIRE(sources_build_fails_at(&sources_capability, &zones, &sources_mtrr,
            &sources_ledger, LAPISID_NPT_MAX_REGIONS,
            LAPISID_STATUS_AUDIT_REQUIRED, LAPISID_NPT_SOURCES_NOT_BOUND,
            LAPISID_NPT_SOURCES_INDEX_NONE) == 0);
    memcpy(&map, &sources_mtrr, sizeof(map));
    map.logical_processor_count = 3;
    REQUIRE(lapisid_mtrr_map_check(&map) == LAPISID_STATUS_OK);
    REQUIRE(sources_build_fails_at(&sources_capability, &sources_zones, &map,
            &sources_ledger, LAPISID_NPT_MAX_REGIONS,
            LAPISID_STATUS_AUDIT_REQUIRED, LAPISID_NPT_SOURCES_NOT_BOUND,
            LAPISID_NPT_SOURCES_INDEX_NONE) == 0);
    memcpy(&map, &sources_mtrr, sizeof(map));
    map.physical_address_bits = 47;
    REQUIRE(lapisid_mtrr_map_check(&map) == LAPISID_STATUS_OK);
    REQUIRE(sources_build_fails_at(&sources_capability, &sources_zones, &map,
            &sources_ledger, LAPISID_NPT_MAX_REGIONS,
            LAPISID_STATUS_AUDIT_REQUIRED, LAPISID_NPT_SOURCES_NOT_BOUND,
            LAPISID_NPT_SOURCES_INDEX_NONE) == 0);
    REQUIRE(sources_ledger_at(&sources_other_ledger, sources_other_records,
            LAPISID_BACKEND_VMX, 48, SOURCES_LEDGER_B,
            SOURCES_LEDGER_B_SIZE) == 0);
    REQUIRE(sources_build_fails_at(&sources_capability, &sources_zones,
            &sources_mtrr, &sources_other_ledger, LAPISID_NPT_MAX_REGIONS,
            LAPISID_STATUS_AUDIT_REQUIRED, LAPISID_NPT_SOURCES_NOT_BOUND,
            LAPISID_NPT_SOURCES_INDEX_NONE) == 0);
    REQUIRE(sources_ledger_at(&sources_other_ledger, sources_other_records,
            LAPISID_BACKEND_SVM, 47, SOURCES_LEDGER_B,
            SOURCES_LEDGER_B_SIZE) == 0);
    REQUIRE(sources_build_fails_at(&sources_capability, &sources_zones,
            &sources_mtrr, &sources_other_ledger, LAPISID_NPT_MAX_REGIONS,
            LAPISID_STATUS_AUDIT_REQUIRED, LAPISID_NPT_SOURCES_NOT_BOUND,
            LAPISID_NPT_SOURCES_INDEX_NONE) == 0);
    ranges[0].base = SOURCES_LEDGER_A;
    ranges[0].size = SOURCES_LEDGER_A_SIZE;
    ranges[1].base = SOURCES_LEDGER_B;
    ranges[1].size = SOURCES_LEDGER_B_SIZE;
    memset(&sources_other_ledger, 0, sizeof(sources_other_ledger));
    REQUIRE(lapisid_page_ledger_initialize(ranges, 2, LAPISID_BACKEND_SVM, 48,
            3, sources_other_records, NPT_TEST_RECORDS,
            &sources_other_ledger) == LAPISID_STATUS_OK);
    REQUIRE(sources_build_fails_at(&sources_capability, &sources_zones,
            &sources_mtrr, &sources_other_ledger, LAPISID_NPT_MAX_REGIONS,
            LAPISID_STATUS_AUDIT_REQUIRED, LAPISID_NPT_SOURCES_NOT_BOUND,
            LAPISID_NPT_SOURCES_INDEX_NONE) == 0);
    REQUIRE(sources_check_is_at(&sources_capability, &sources_zones,
            &sources_mtrr, &sources_other_ledger, sources_regions,
            sources_region_count, LAPISID_STATUS_AUDIT_REQUIRED,
            LAPISID_NPT_SOURCES_NOT_BOUND, LAPISID_NPT_SOURCES_INDEX_NONE) == 0);
    /* The same ledger for two LPs, nothing claimed, is bound. */
    memset(&sources_other_ledger, 0, sizeof(sources_other_ledger));
    REQUIRE(lapisid_page_ledger_initialize(ranges, 2, LAPISID_BACKEND_SVM, 48,
            2, sources_other_records, NPT_TEST_RECORDS,
            &sources_other_ledger) == LAPISID_STATUS_OK);
    REQUIRE(sources_build_is_at(&sources_capability, &sources_zones,
            &sources_mtrr, &sources_other_ledger, LAPISID_NPT_MAX_REGIONS,
            sources_expected, SOURCES_TEST_RANGES) == 0);

    /* The DRAM zone below 4 GBytes may not reach FEC00000h: TOP_MEM at
     * FF000000h, the first 8-MByte boundary above it, or at 4 GBytes is
     * refused, after the binding and before the counts. */
    zones_set(&zones, UINT64_C(0xff000000), ZONES_TEST_TOP_MEM2, 48);
    REQUIRE(lapisid_memory_zones_check(&zones) == LAPISID_STATUS_OK);
    REQUIRE(sources_build_fails_at(&sources_capability, &zones, &sources_mtrr,
            &sources_ledger, LAPISID_NPT_MAX_REGIONS,
            LAPISID_STATUS_AUDIT_REQUIRED,
            LAPISID_NPT_SOURCES_PLATFORM_MMIO_IN_DRAM,
            LAPISID_NPT_SOURCES_INDEX_NONE) == 0);
    REQUIRE(sources_check_is_at(&sources_capability, &zones, &sources_mtrr,
            &sources_ledger, sources_regions, sources_region_count,
            LAPISID_STATUS_AUDIT_REQUIRED,
            LAPISID_NPT_SOURCES_PLATFORM_MMIO_IN_DRAM,
            LAPISID_NPT_SOURCES_INDEX_NONE) == 0);
    zones_set(&zones, ZONES_4G, ZONES_TEST_TOP_MEM2, 48);
    sources_map_count = 0;
    sources_cut_count = LAPISID_NPT_SOURCES_MAX_DEVICE_CUTS + 1u;
    REQUIRE(sources_build_fails_at(&sources_capability, &zones, &sources_mtrr,
            &sources_ledger, LAPISID_NPT_MAX_REGIONS,
            LAPISID_STATUS_AUDIT_REQUIRED,
            LAPISID_NPT_SOURCES_PLATFORM_MMIO_IN_DRAM,
            LAPISID_NPT_SOURCES_INDEX_NONE) == 0);
    REQUIRE(sources_check_is_at(&sources_capability, &zones, &sources_mtrr,
            &sources_ledger, sources_regions, sources_region_count,
            LAPISID_STATUS_AUDIT_REQUIRED,
            LAPISID_NPT_SOURCES_PLATFORM_MMIO_IN_DRAM,
            LAPISID_NPT_SOURCES_INDEX_NONE) == 0);
    sources_reset_map();
    sources_cut_count = 0;
    zones.logical_processor_count = 3;
    REQUIRE(sources_build_fails_at(&sources_capability, &zones, &sources_mtrr,
            &sources_ledger, LAPISID_NPT_MAX_REGIONS,
            LAPISID_STATUS_AUDIT_REQUIRED, LAPISID_NPT_SOURCES_NOT_BOUND,
            LAPISID_NPT_SOURCES_INDEX_NONE) == 0);

    /* The descriptor count, 0 and one too many; the region count. */
    sources_map_count = 0;
    REQUIRE(sources_build_fails_at(&sources_capability, &sources_zones,
            &sources_mtrr, &sources_ledger, LAPISID_NPT_MAX_REGIONS,
            LAPISID_STATUS_INVALID_ARGUMENT,
            LAPISID_NPT_SOURCES_INVALID_ARGUMENT,
            LAPISID_NPT_SOURCES_INDEX_NONE) == 0);
    REQUIRE(sources_check_is(LAPISID_STATUS_INVALID_ARGUMENT,
            LAPISID_NPT_SOURCES_INVALID_ARGUMENT,
            LAPISID_NPT_SOURCES_INDEX_NONE) == 0);
    sources_map_count = LAPISID_NPT_SOURCES_MAX_DESCRIPTORS + 1u;
    REQUIRE(sources_build_fails_at(&sources_capability, &sources_zones,
            &sources_mtrr, &sources_ledger, LAPISID_NPT_MAX_REGIONS,
            LAPISID_STATUS_INVALID_ARGUMENT,
            LAPISID_NPT_SOURCES_INVALID_ARGUMENT,
            LAPISID_NPT_SOURCES_INDEX_NONE) == 0);
    REQUIRE(sources_check_is(LAPISID_STATUS_INVALID_ARGUMENT,
            LAPISID_NPT_SOURCES_INVALID_ARGUMENT,
            LAPISID_NPT_SOURCES_INDEX_NONE) == 0);
    sources_reset_map();
    /* The device cut count: the most, then one too many, which is found
     * before the cuts' shapes. */
    for (i = 0; i < LAPISID_NPT_SOURCES_MAX_DEVICE_CUTS; ++i)
        sources_cut(i, UINT64_C(0xd0000000) + UINT64_C(0x1000) * i,
                    UINT64_C(0x1000));
    sources_cut_count = LAPISID_NPT_SOURCES_MAX_DEVICE_CUTS;
    REQUIRE(sources_build_is((const lapisid_npt_source_range *)0,
            SOURCES_TEST_RANGES) == 0);
    REQUIRE(sources_range_is(7, UINT64_C(0xd0010000), UINT64_C(0x2ed30000),
            1, 0) == 0);
    sources_cut_count = LAPISID_NPT_SOURCES_MAX_DEVICE_CUTS + 1u;
    REQUIRE(sources_build_fails_at(&sources_capability, &sources_zones,
            &sources_mtrr, &sources_ledger, LAPISID_NPT_MAX_REGIONS,
            LAPISID_STATUS_INVALID_ARGUMENT,
            LAPISID_NPT_SOURCES_INVALID_ARGUMENT,
            LAPISID_NPT_SOURCES_INDEX_NONE) == 0);
    REQUIRE(sources_check_is(LAPISID_STATUS_INVALID_ARGUMENT,
            LAPISID_NPT_SOURCES_INVALID_ARGUMENT,
            LAPISID_NPT_SOURCES_INDEX_NONE) == 0);
    /* Both counts come before the region count. */
    sources_region_count = 0;
    REQUIRE(sources_check_is(LAPISID_STATUS_INVALID_ARGUMENT,
            LAPISID_NPT_SOURCES_INVALID_ARGUMENT,
            LAPISID_NPT_SOURCES_INDEX_NONE) == 0);
    sources_cut_count = 0;
    sources_map_count = 0;
    REQUIRE(sources_check_is(LAPISID_STATUS_INVALID_ARGUMENT,
            LAPISID_NPT_SOURCES_INVALID_ARGUMENT,
            LAPISID_NPT_SOURCES_INDEX_NONE) == 0);
    sources_reset_map();
    memset(sources_cuts, 0, sizeof(sources_cuts));
    REQUIRE(sources_check_is(LAPISID_STATUS_INVALID_ARGUMENT,
            LAPISID_NPT_SOURCES_REGIONS_INVALID,
            LAPISID_NPT_SOURCES_INDEX_NONE) == 0);
    sources_region_count = LAPISID_NPT_MAX_REGIONS + 1u;
    REQUIRE(sources_check_is(LAPISID_STATUS_INVALID_ARGUMENT,
            LAPISID_NPT_SOURCES_REGIONS_INVALID,
            LAPISID_NPT_SOURCES_INDEX_NONE) == 0);
    sources_reset_regions();

    /* The sources or the count over an input, or over each other. */
    count = UINT32_C(0x5a5a);
    REQUIRE(lapisid_npt_sources_build(&sources_capability, &sources_zones,
            &sources_mtrr, &sources_ledger, sources_map, sources_map_count,
            sources_cuts, sources_cut_count,
            (lapisid_npt_source_range *)(void *)&sources_map[3],
            LAPISID_NPT_MAX_REGIONS, &count, &report) ==
            LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(report.reason == LAPISID_NPT_SOURCES_INVALID_ARGUMENT &&
            count == UINT32_C(0x5a5a));
    REQUIRE(memcmp(sources_map, sources_map_fixture,
                   sizeof(sources_map_fixture)) == 0);
    for (i = 0; i < 6u; ++i) {
        void *place = i == 0 ? (void *)&sources_capability :
            i == 1 ? (void *)&sources_zones : i == 2 ? (void *)&sources_mtrr :
            i == 3 ? (void *)&sources_ledger :
            i == 4 ? (void *)&sources_records[NPT_TEST_RECORDS - 1u] :
            (void *)&sources_map[sources_map_count - 1u];
        report.reason = (lapisid_npt_sources_reason)99;
        REQUIRE(lapisid_npt_sources_build(&sources_capability, &sources_zones,
                &sources_mtrr, &sources_ledger, sources_map, sources_map_count,
                sources_cuts, sources_cut_count,
                sources_out, LAPISID_NPT_MAX_REGIONS, (uint32_t *)place,
                &report) == LAPISID_STATUS_INVALID_ARGUMENT);
        REQUIRE(report.reason == LAPISID_NPT_SOURCES_INVALID_ARGUMENT);
    }
    REQUIRE(sources_setup() == 0);
    /* The count right after a sources array of 5 entries does not overlap
     * it, and inside an array of 12 it does. */
    REQUIRE(lapisid_npt_sources_build(&sources_capability, &sources_zones,
            &sources_mtrr, &sources_ledger, sources_map, sources_map_count,
            sources_cuts, sources_cut_count,
            sources_out, 5, (uint32_t *)(void *)&sources_out[5], &report) ==
            LAPISID_STATUS_UNSUPPORTED);
    REQUIRE(report.reason == LAPISID_NPT_SOURCES_TOO_MANY_RANGES);
    REQUIRE(lapisid_npt_sources_build(&sources_capability, &sources_zones,
            &sources_mtrr, &sources_ledger, sources_map, sources_map_count,
            sources_cuts, sources_cut_count, sources_out, SOURCES_TEST_RANGES,
            (uint32_t *)(void *)&sources_out[5], &report) ==
            LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(report.reason == LAPISID_NPT_SOURCES_INVALID_ARGUMENT);
    /* Sources right after the descriptors do not overlap them; with one
     * descriptor more they do. */
    REQUIRE(lapisid_npt_sources_build(&sources_capability, &sources_zones,
            &sources_mtrr, &sources_ledger, sources_map, sources_map_count,
            sources_cuts, sources_cut_count,
            (lapisid_npt_source_range *)(void *)&sources_map[sources_map_count],
            SOURCES_TEST_RANGES, &count, &report) == LAPISID_STATUS_OK);
    REQUIRE(count == SOURCES_TEST_RANGES &&
            memcmp(&sources_map[sources_map_count], sources_expected,
                   sizeof(sources_expected)) == 0);
    sources_reset_map();
    REQUIRE(lapisid_npt_sources_build(&sources_capability, &sources_zones,
            &sources_mtrr, &sources_ledger, sources_map,
            sources_map_count + 1u, sources_cuts, sources_cut_count,
            (lapisid_npt_source_range *)(void *)&sources_map[sources_map_count],
            SOURCES_TEST_RANGES, &count, &report) ==
            LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(report.reason == LAPISID_NPT_SOURCES_INVALID_ARGUMENT);
    /* Sources over the descriptors in one storage. */
    memcpy(sources_alias.descriptors, sources_map, sizeof(sources_map[0]));
    REQUIRE(lapisid_npt_sources_build(&sources_capability, &sources_zones,
            &sources_mtrr, &sources_ledger, sources_alias.descriptors, 1,
            sources_cuts, sources_cut_count, sources_alias.sources, 4, &count,
            &report) ==
            LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(report.reason == LAPISID_NPT_SOURCES_INVALID_ARGUMENT);
    /* The sources, the count or the report over a device cut, which the
     * build or check leaves unchanged; with no device cut, the array is
     * empty and nothing overlaps it. */
    sources_reset_map();
    sources_alias.cuts[0].base = UINT64_C(0xfd210000);
    sources_alias.cuts[0].size = UINT64_C(0x1000);
    sources_alias.cuts[1].base = UINT64_C(0xfd212000);
    sources_alias.cuts[1].size = UINT64_C(0x1000);
    count = UINT32_C(0x5a5a);
    REQUIRE(lapisid_npt_sources_build(&sources_capability, &sources_zones,
            &sources_mtrr, &sources_ledger, sources_map, sources_map_count,
            sources_alias.cuts, 1, sources_alias.sources, 4, &count,
            &report) == LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(report.reason == LAPISID_NPT_SOURCES_INVALID_ARGUMENT &&
            count == UINT32_C(0x5a5a));
    REQUIRE(lapisid_npt_sources_build(&sources_capability, &sources_zones,
            &sources_mtrr, &sources_ledger, sources_map, sources_map_count,
            sources_alias.cuts, 1, sources_out, LAPISID_NPT_MAX_REGIONS,
            &sources_alias.words[2], &report) ==
            LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(report.reason == LAPISID_NPT_SOURCES_INVALID_ARGUMENT);
    REQUIRE(lapisid_npt_sources_build(&sources_capability, &sources_zones,
            &sources_mtrr, &sources_ledger, sources_map, sources_map_count,
            sources_alias.cuts, 1, sources_out, LAPISID_NPT_MAX_REGIONS,
            &count, &sources_alias.report) ==
            LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_npt_sources_check(&sources_capability, &sources_zones,
            &sources_mtrr, &sources_ledger, sources_map, sources_map_count,
            &sources_alias.cuts[1], 1, sources_regions, sources_region_count,
            (lapisid_npt_sources_report *)(void *)&sources_alias.words[6]) ==
            LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(sources_alias.cuts[0].base == UINT64_C(0xfd210000) &&
            sources_alias.cuts[0].size == UINT64_C(0x1000) &&
            sources_alias.cuts[1].base == UINT64_C(0xfd212000) &&
            sources_alias.cuts[1].size == UINT64_C(0x1000) &&
            count == UINT32_C(0x5a5a));
    REQUIRE(lapisid_npt_sources_build(&sources_capability, &sources_zones,
            &sources_mtrr, &sources_ledger, sources_map, sources_map_count,
            sources_alias.cuts, 0, sources_out, LAPISID_NPT_MAX_REGIONS,
            &sources_alias.words[0], &report) == LAPISID_STATUS_OK);
    REQUIRE(sources_alias.words[0] == SOURCES_TEST_RANGES &&
            report.reason == LAPISID_NPT_SOURCES_OK);
    REQUIRE(lapisid_npt_sources_check(&sources_capability, &sources_zones,
            &sources_mtrr, &sources_ledger, sources_map, sources_map_count,
            sources_alias.cuts, 0, sources_regions, sources_region_count,
            &sources_alias.report) == LAPISID_STATUS_OK);
    REQUIRE(sources_alias.report.reason == LAPISID_NPT_SOURCES_OK &&
            sources_alias.report.index == LAPISID_NPT_SOURCES_INDEX_NONE);
    /* An empty sources array right after the report does not overlap it:
     * the report is written. */
    memset(&sources_alias, 0x5a, sizeof(sources_alias));
    REQUIRE(lapisid_npt_sources_build(&sources_capability, &sources_zones,
            &sources_mtrr, &sources_ledger, sources_map, sources_map_count,
            sources_cuts, sources_cut_count,
            (lapisid_npt_source_range *)(void *)&sources_alias.words[2], 0,
            &sources_alias.words[6],
            (lapisid_npt_sources_report *)(void *)&sources_alias.words[0]) ==
            LAPISID_STATUS_UNSUPPORTED);
    REQUIRE(sources_alias.words[0] ==
            (uint32_t)LAPISID_NPT_SOURCES_TOO_MANY_RANGES &&
            sources_alias.words[1] == LAPISID_NPT_SOURCES_INDEX_NONE &&
            sources_alias.words[2] == UINT32_C(0x5a5a5a5a) &&
            sources_alias.words[6] == UINT32_C(0x5a5a5a5a));

    /* The report over an input or an output: nothing is written. The count
     * is a word of the alias storage, so that the report fits there. */
    for (i = 0; i < 8u; ++i) {
        void *place = i == 0 ? (void *)&sources_capability :
            i == 1 ? (void *)&sources_zones : i == 2 ? (void *)&sources_mtrr :
            i == 3 ? (void *)&sources_ledger :
            i == 4 ? (void *)&sources_records[0] :
            i == 5 ? (void *)&sources_map[3] :
            i == 6 ? (void *)&sources_out[LAPISID_NPT_MAX_REGIONS - 1u] :
            (void *)&sources_alias.words[0];
        unsigned char saved[sizeof(lapisid_npt_sources_report)];
        sources_alias.words[0] = UINT32_C(0x5a5a);
        sources_alias.words[1] = UINT32_C(0x5a5a);
        memcpy(saved, place, sizeof(saved));
        REQUIRE(lapisid_npt_sources_build(&sources_capability, &sources_zones,
                &sources_mtrr, &sources_ledger, sources_map, sources_map_count,
                sources_cuts, sources_cut_count,
                sources_out, LAPISID_NPT_MAX_REGIONS, &sources_alias.words[0],
                (lapisid_npt_sources_report *)place) ==
                LAPISID_STATUS_INVALID_ARGUMENT);
        REQUIRE(memcmp(saved, place, sizeof(saved)) == 0);
    }
    for (i = 0; i < 7u; ++i) {
        void *place = i == 0 ? (void *)&sources_capability :
            i == 1 ? (void *)&sources_zones : i == 2 ? (void *)&sources_mtrr :
            i == 3 ? (void *)&sources_ledger :
            i == 4 ? (void *)&sources_records[NPT_TEST_RECORDS - 1u] :
            i == 5 ? (void *)&sources_map[0] :
            (void *)&sources_regions[SOURCES_TEST_REGIONS - 1u];
        unsigned char saved[sizeof(lapisid_npt_sources_report)];
        memcpy(saved, place, sizeof(saved));
        REQUIRE(lapisid_npt_sources_check(&sources_capability, &sources_zones,
                &sources_mtrr, &sources_ledger, sources_map, sources_map_count,
                sources_cuts, sources_cut_count,
                sources_regions, sources_region_count,
                (lapisid_npt_sources_report *)place) ==
                LAPISID_STATUS_INVALID_ARGUMENT);
        REQUIRE(memcmp(saved, place, sizeof(saved)) == 0);
    }
    /* A NULL input is reported, not taken for a range at 0; a report right
     * after the regions is written. */
    memset(&sources_alias, 0x5a, sizeof(sources_alias));
    REQUIRE(lapisid_npt_sources_check(&sources_capability, &sources_zones,
            &sources_mtrr, &sources_ledger,
            (const lapisid_memory_descriptor *)0, sources_map_count,
            sources_cuts, sources_cut_count,
            sources_regions, sources_region_count, &sources_alias.report) ==
            LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(sources_alias.report.reason ==
            LAPISID_NPT_SOURCES_INVALID_ARGUMENT &&
            sources_alias.report.index == LAPISID_NPT_SOURCES_INDEX_NONE);
    memcpy(sources_alias.regions, sources_regions,
           sizeof(sources_regions[0]) * 3u);
    REQUIRE(lapisid_npt_sources_check(&sources_capability, &sources_zones,
            &sources_mtrr, &sources_ledger, sources_map, sources_map_count,
            sources_cuts, sources_cut_count, sources_alias.regions, 3,
            (lapisid_npt_sources_report *)(void *)&sources_alias.regions[3]) ==
            LAPISID_STATUS_AUDIT_REQUIRED);
    REQUIRE(((lapisid_npt_sources_report *)(void *)&sources_alias.regions[3])
            ->reason == LAPISID_NPT_SOURCES_REGIONS_MISMATCH &&
            ((lapisid_npt_sources_report *)(void *)&sources_alias.regions[3])
            ->index == 3u);
    return 0;
}

/* Every refusal of the memory map, at the descriptor or ledger range at
 * fault, by build and check alike. */
static int test_npt_sources_refusals(void)
{
    static const uint32_t refused_types[] = {
        12u, 13u, 14u, 15u, 16u, UINT32_C(0x6fffffff), UINT32_C(0x70000000),
        UINT32_C(0x7fffffff), UINT32_C(0x80000000), UINT32_C(0xffffffff)
    };
    static const uint32_t ram_types[] = {
        LAPISID_EFI_LOADER_CODE, LAPISID_EFI_LOADER_DATA,
        LAPISID_EFI_BOOT_SERVICES_CODE, LAPISID_EFI_BOOT_SERVICES_DATA,
        LAPISID_EFI_RUNTIME_SERVICES_CODE, LAPISID_EFI_RUNTIME_SERVICES_DATA,
        LAPISID_EFI_CONVENTIONAL_MEMORY, LAPISID_EFI_ACPI_RECLAIM_MEMORY,
        LAPISID_EFI_ACPI_MEMORY_NVS
    };
    static lapisid_svm_capability capability;
    const uint32_t last = SOURCES_TEST_DESCRIPTORS;
    uint32_t i;
    REQUIRE(sources_setup() == 0);

    /* Shape: alignment, pages, reserved field, the 2^52 end. */
    SOURCES_INVALID(sources_map[5].physical_start += UINT64_C(0x800),
                    LAPISID_NPT_SOURCES_DESCRIPTOR_MALFORMED, 5);
    SOURCES_INVALID(sources_map[5].page_count = 0,
                    LAPISID_NPT_SOURCES_DESCRIPTOR_MALFORMED, 5);
    SOURCES_INVALID(sources_map[5].reserved = 1,
                    LAPISID_NPT_SOURCES_DESCRIPTOR_MALFORMED, 5);
    SOURCES_INVALID((sources_set(last, UINT64_C(0x10000000000000),
                     UINT64_C(0x10000000001000), SRC_UNUSABLE),
                     sources_map_count = last + 1u),
                    LAPISID_NPT_SOURCES_DESCRIPTOR_MALFORMED, last);
    SOURCES_INVALID((sources_set(last, UINT64_C(0xffffffffff000),
                     UINT64_C(0x10000000001000), SRC_UNUSABLE),
                     sources_map_count = last + 1u),
                    LAPISID_NPT_SOURCES_DESCRIPTOR_MALFORMED, last);
    SOURCES_INVALID((sources_set(last, UINT64_C(0x8000000000000000), 0,
                     SRC_UNUSABLE), sources_map[last].page_count = 1,
                     sources_map_count = last + 1u),
                    LAPISID_NPT_SOURCES_DESCRIPTOR_MALFORMED, last);
    SOURCES_INVALID((sources_map[last - 1u].page_count = UINT64_MAX),
                    LAPISID_NPT_SOURCES_DESCRIPTOR_MALFORMED, last - 1u);
    /* Ending at 2^52 has the shape, but lies beyond the space. */
    SOURCES_AUDIT((sources_set(last, UINT64_C(0xffffffffff000),
                   UINT64_C(0x10000000000000), SRC_UNUSABLE),
                   sources_map_count = last + 1u),
                  LAPISID_NPT_SOURCES_BEYOND_SPACE, last);
    /* Order: overlap, or not sorted; adjacent is fine (the fixture). */
    SOURCES_INVALID(sources_map[6].physical_start -= UINT64_C(0x1000),
                    LAPISID_NPT_SOURCES_DESCRIPTOR_OVERLAP, 6);
    SOURCES_INVALID((sources_map[21] = sources_map_fixture[23],
                     sources_map[23] = sources_map_fixture[21]),
                    LAPISID_NPT_SOURCES_DESCRIPTOR_OVERLAP, 22);
    /* Every shape check comes before every policy check. */
    SOURCES_INVALID((sources_map[0].type = 12u, sources_map[23].page_count = 0),
                    LAPISID_NPT_SOURCES_DESCRIPTOR_MALFORMED, 23);

    /* Types. */
    for (i = 0; i < sizeof(refused_types) / sizeof(refused_types[0]); ++i)
        SOURCES_AUDIT(sources_map[12].type = refused_types[i],
                      LAPISID_NPT_SOURCES_TYPE_REFUSED, 12);
    /* Policy follows descriptor order. */
    SOURCES_AUDIT((sources_map[3].type = 13u, sources_map[2].type = 14u),
                  LAPISID_NPT_SOURCES_TYPE_REFUSED, 2);

    /* Beyond the nested space: with a guest width of 40, a descriptor may
     * end at 2^40 but not above it. */
    memcpy(&capability, &sources_capability, sizeof(capability));
    capability.guest_physical_address_bits = 40;
    sources_reset_map();
    sources_set(last, UINT64_C(0xfffffff000), UINT64_C(0x10000000000),
                SRC_UNUSABLE);
    sources_map_count = last + 1u;
    REQUIRE(sources_build_is_at(&capability, &sources_zones, &sources_mtrr,
            &sources_ledger, LAPISID_NPT_MAX_REGIONS, sources_expected,
            SOURCES_TEST_RANGES) == 0);
    sources_set(last, UINT64_C(0xfffffff000), UINT64_C(0x10000001000),
                SRC_UNUSABLE);
    REQUIRE(sources_build_fails_at(&capability, &sources_zones, &sources_mtrr,
            &sources_ledger, LAPISID_NPT_MAX_REGIONS,
            LAPISID_STATUS_AUDIT_REQUIRED, LAPISID_NPT_SOURCES_BEYOND_SPACE,
            last) == 0);
    /* The top reserved region follows the effective width, not A: with A =
     * 40 and E = 48, the page at 2^40 - 12 GBytes is fine. */
    sources_set(last, UINT64_C(0xfd00000000), UINT64_C(0xfd00001000),
                SRC_UNUSABLE);
    REQUIRE(sources_build_is_at(&capability, &sources_zones, &sources_mtrr,
            &sources_ledger, LAPISID_NPT_MAX_REGIONS, sources_expected,
            SOURCES_TEST_RANGES) == 0);

    /* The top reserved region at E = 48, from both sides. */
    sources_reset_map();
    sources_set(last, SOURCES_TOP_48 - UINT64_C(0x1000), SOURCES_TOP_48,
                SRC_UNUSABLE);
    sources_map_count = last + 1u;
    REQUIRE(sources_build_is(sources_expected, SOURCES_TEST_RANGES) == 0);
    SOURCES_AUDIT((sources_set(last, SOURCES_TOP_48,
                   SOURCES_TOP_48 + UINT64_C(0x1000), SRC_UNUSABLE),
                   sources_map_count = last + 1u),
                  LAPISID_NPT_SOURCES_TOP_RESERVED, last);
    SOURCES_AUDIT((sources_set(last, SOURCES_TOP_48 - UINT64_C(0x1000),
                   SOURCES_TOP_48 + UINT64_C(0x1000), SRC_UNUSABLE),
                   sources_map_count = last + 1u),
                  LAPISID_NPT_SOURCES_TOP_RESERVED, last);
    SOURCES_AUDIT((sources_set(last, UINT64_C(0xfffffffff000),
                   UINT64_C(0x1000000000000), SRC_UNUSABLE),
                   sources_map_count = last + 1u),
                  LAPISID_NPT_SOURCES_TOP_RESERVED, last);
    /* With memory encryption taking 5 bits, E = A = 43 and the region moves
     * down with E; the ledger then has width 43. */
    memcpy(&capability, &sources_capability, sizeof(capability));
    capability.memory_encryption_enabled = 1;
    capability.effective_physical_address_bits = 43;
    capability.c_bit_position = 47;
    REQUIRE(lapisid_svm_capability_check(&capability) == LAPISID_STATUS_OK &&
            lapisid_npt_space_address_bits(&capability) == 43u);
    REQUIRE(sources_ledger_at(&sources_other_ledger, sources_other_records,
            LAPISID_BACKEND_SVM, 43, SOURCES_LEDGER_B,
            SOURCES_LEDGER_B_SIZE) == 0);
    sources_reset_map();
    sources_set(last, SOURCES_TOP_43 - UINT64_C(0x1000), SOURCES_TOP_43,
                SRC_UNUSABLE);
    sources_map_count = last + 1u;
    REQUIRE(sources_build_is_at(&capability, &sources_zones, &sources_mtrr,
            &sources_other_ledger, LAPISID_NPT_MAX_REGIONS, sources_expected,
            SOURCES_TEST_RANGES) == 0);
    sources_set(last, SOURCES_TOP_43, SOURCES_TOP_43 + UINT64_C(0x1000),
                SRC_UNUSABLE);
    REQUIRE(sources_build_fails_at(&capability, &sources_zones, &sources_mtrr,
            &sources_other_ledger, LAPISID_NPT_MAX_REGIONS,
            LAPISID_STATUS_AUDIT_REQUIRED, LAPISID_NPT_SOURCES_TOP_RESERVED,
            last) == 0);

    /* RAM and ACPIMemoryNVS only in the DRAM zone: every such type in the
     * MMIO zone below 4 GBytes, across TOP_MEM, and across TOP_MEM2. */
    for (i = 0; i < sizeof(ram_types) / sizeof(ram_types[0]); ++i) {
        SOURCES_AUDIT(sources_map[15].type = ram_types[i],
                      LAPISID_NPT_SOURCES_RAM_OUTSIDE_DRAM, 15);
        SOURCES_AUDIT(sources_set(14, UINT64_C(0xc8000000),
                      UINT64_C(0xd0001000), ram_types[i]),
                      LAPISID_NPT_SOURCES_RAM_OUTSIDE_DRAM, 14);
        SOURCES_AUDIT(sources_set(23, UINT64_C(0x200010000),
                      UINT64_C(0x440001000), ram_types[i]),
                      LAPISID_NPT_SOURCES_RAM_OUTSIDE_DRAM, 23);
    }
    /* ... and up to TOP_MEM they are fine. */
    SOURCES_ACCEPTS(sources_map[14].type = SRC_NVS, SOURCES_TEST_RANGES);
    SOURCES_ACCEPTS(sources_map[14].type = SRC_CONV, SOURCES_TEST_RANGES - 1u);

    /* MemoryMappedIO in the DRAM zone only below 1 MByte. */
    SOURCES_AUDIT(sources_map[14].type = SRC_MMIO,
                  LAPISID_NPT_SOURCES_MMIO_IN_DRAM, 14);
    SOURCES_AUDIT(sources_map[22].type = SRC_MMIO,
                  LAPISID_NPT_SOURCES_MMIO_IN_DRAM, 22);
    SOURCES_AUDIT((sources_set(2, UINT64_C(0xe0000), UINT64_C(0x101000),
                   SRC_MMIO), sources_set(3, UINT64_C(0x101000),
                   UINT64_C(0x8000000), SRC_CONV)),
                  LAPISID_NPT_SOURCES_MMIO_IN_DRAM, 2);

    /* MemoryMappedIO and ReservedMemoryType in the MMIO zone from 4 GBytes
     * up, above TOP_MEM2, except in the HyperTransport hole
     * FD_0000_0000h..FF_FFFF_FFFFh that some firmware describes: there they
     * are not present. Crossing either end of the hole is refused. */
    for (i = 0; i < 2u; ++i) {
        const uint32_t type = i == 0 ? SRC_RES : SRC_MMIO;
        SOURCES_AUDIT((sources_set(last, UINT64_C(0x440000000),
                       UINT64_C(0x440001000), type),
                       sources_map_count = last + 1u),
                      LAPISID_NPT_SOURCES_MMIO_UNCLASSIFIED, last);
        SOURCES_AUDIT((sources_set(last, UINT64_C(0xfcfffff000),
                       UINT64_C(0xfd00001000), type),
                       sources_map_count = last + 1u),
                      LAPISID_NPT_SOURCES_MMIO_UNCLASSIFIED, last);
        SOURCES_AUDIT((sources_set(last, UINT64_C(0xfffffff000),
                       UINT64_C(0x10000001000), type),
                       sources_map_count = last + 1u),
                      LAPISID_NPT_SOURCES_MMIO_UNCLASSIFIED, last);
        SOURCES_ACCEPTS((sources_set(last, UINT64_C(0xfd00000000),
                         UINT64_C(0x10000000000), type),
                         sources_map_count = last + 1u), SOURCES_TEST_RANGES);
        REQUIRE(memcmp(sources_out, sources_expected,
                       sizeof(sources_expected)) == 0);
    }

    /* RAM a cut removes: a ledger range, wholly or in part.
     * RuntimeServicesData is not refused for the cut but by the ledger
     * rule. */
    for (i = 0; i < 8u; ++i) {
        const int runtime_data =
            ram_types[i] == LAPISID_EFI_RUNTIME_SERVICES_DATA;
        SOURCES_AUDIT(sources_map[4].type = ram_types[i],
                      runtime_data ? LAPISID_NPT_SOURCES_LEDGER_NOT_RESERVED :
                          LAPISID_NPT_SOURCES_RAM_CUT,
                      runtime_data ? 0u : 4u);
    }
    SOURCES_AUDIT((sources_set(3, UINT64_C(0x100000), UINT64_C(0x8001000),
                   SRC_CONV), sources_set(4, UINT64_C(0x8001000),
                   UINT64_C(0x8100000), SRC_RES)),
                  LAPISID_NPT_SOURCES_RAM_CUT, 3);
    SOURCES_AUDIT(sources_map[22].type = LAPISID_EFI_BOOT_SERVICES_DATA,
                  LAPISID_NPT_SOURCES_RAM_CUT, 22);
    /* ... the local APIC page wherever it is (C0000000h here): RAM on it is
     * refused, RAM on either side of it is not. */
    sources_reset_map();
    sources_set(13, UINT64_C(0xb0500000), UINT64_C(0xc0000000), SRC_CONV);
    sources_insert(14, UINT64_C(0xc0000000), UINT64_C(0xc0001000), SRC_CONV);
    REQUIRE(sources_build_fails_at(&sources_capability, &sources_zones,
            &sources_apic_mtrr, &sources_ledger, LAPISID_NPT_MAX_REGIONS,
            LAPISID_STATUS_AUDIT_REQUIRED, LAPISID_NPT_SOURCES_RAM_CUT,
            14) == 0);
    sources_map[14].type = SRC_RES;
    sources_insert(15, UINT64_C(0xc0001000), UINT64_C(0xc8000000), SRC_CONV);
    REQUIRE(sources_build_is_at(&sources_capability, &sources_zones,
            &sources_apic_mtrr, &sources_ledger, LAPISID_NPT_MAX_REGIONS,
            (const lapisid_npt_source_range *)0,
            SOURCES_TEST_RANGES + 1u) == 0);
    REQUIRE(sources_range_is(5, UINT64_C(0xb0500000), UINT64_C(0x0fb00000),
            7, 1) == 0);
    REQUIRE(sources_range_is(6, UINT64_C(0xc0001000), UINT64_C(0x07fff000),
            7, 1) == 0);
    REQUIRE(memcmp(&sources_out[7], &sources_expected[6],
                   sizeof(sources_expected[0]) * 6u) == 0);
    /* ... but RuntimeServicesData on it is cut, not refused, unlike
     * RuntimeServicesCode. */
    sources_reset_map();
    sources_set(13, UINT64_C(0xb0500000), UINT64_C(0xc0000000), SRC_CONV);
    sources_insert(14, UINT64_C(0xc0000000), UINT64_C(0xc8000000),
                   LAPISID_EFI_RUNTIME_SERVICES_DATA);
    REQUIRE(sources_build_is_at(&sources_capability, &sources_zones,
            &sources_apic_mtrr, &sources_ledger, LAPISID_NPT_MAX_REGIONS,
            (const lapisid_npt_source_range *)0,
            SOURCES_TEST_RANGES + 1u) == 0);
    REQUIRE(sources_range_is(5, UINT64_C(0xb0500000), UINT64_C(0x0fb00000),
            7, 1) == 0);
    REQUIRE(sources_range_is(6, UINT64_C(0xc0001000), UINT64_C(0x07fff000),
            7, 1) == 0);
    REQUIRE(memcmp(&sources_out[7], &sources_expected[6],
                   sizeof(sources_expected[0]) * 6u) == 0);
    sources_map[14].type = LAPISID_EFI_RUNTIME_SERVICES_CODE;
    REQUIRE(sources_build_fails_at(&sources_capability, &sources_zones,
            &sources_apic_mtrr, &sources_ledger, LAPISID_NPT_MAX_REGIONS,
            LAPISID_STATUS_AUDIT_REQUIRED, LAPISID_NPT_SOURCES_RAM_CUT,
            14) == 0);

    /* TOP_MEM at FE800000h, the highest the zones may have: the platform
     * MMIO block from FEC00000h up stays low MMIO, its TIS pages and
     * interrupt range cut out, and firmware data may reach TOP_MEM. */
    zones_set(&sources_zones, UINT64_C(0xfe800000), ZONES_TEST_TOP_MEM2, 48);
    sources_reset_map();
    sources_set(14, UINT64_C(0xc8000000), UINT64_C(0xfe800000), SRC_RES);
    memmove(&sources_map[15], &sources_map[16], sizeof(sources_map[0]) * 8u);
    sources_use(23);
    REQUIRE(sources_build_is((const lapisid_npt_source_range *)0,
            SOURCES_TEST_RANGES) == 0);
    REQUIRE(memcmp(sources_out, sources_expected,
                   sizeof(sources_expected[0]) * 6u) == 0);
    REQUIRE(sources_range_is(6, UINT64_C(0xc8000000), UINT64_C(0x36800000),
            3, 0) == 0);
    REQUIRE(sources_range_is(7, UINT64_C(0xfe800000), UINT64_C(0x540000),
            1, 0) == 0);
    REQUIRE(memcmp(&sources_out[8], &sources_expected[8],
                   sizeof(sources_expected[0]) * 4u) == 0);
    zones_set(&sources_zones, ZONES_TEST_TOP_MEM, ZONES_TEST_TOP_MEM2, 48);

    /* Ledger ranges only in ReservedMemoryType descriptors of the DRAM
     * zone: another type, a gap at either end, the MMIO zone, no
     * descriptor at all. */
    SOURCES_AUDIT(sources_map[4].type = SRC_NVS,
                  LAPISID_NPT_SOURCES_LEDGER_NOT_RESERVED, 0);
    SOURCES_AUDIT(sources_map[22].type = SRC_UNUSABLE,
                  LAPISID_NPT_SOURCES_LEDGER_NOT_RESERVED, 1);
    SOURCES_AUDIT(sources_map[22].page_count -= 1u,
                  LAPISID_NPT_SOURCES_LEDGER_NOT_RESERVED, 1);
    SOURCES_AUDIT((sources_map[22].physical_start += UINT64_C(0x1000),
                   sources_map[22].page_count -= 1u),
                  LAPISID_NPT_SOURCES_LEDGER_NOT_RESERVED, 1);
    SOURCES_AUDIT((sources_map[4].type = SRC_NVS,
                   sources_map[22].type = SRC_NVS),
                  LAPISID_NPT_SOURCES_LEDGER_NOT_RESERVED, 0);
    REQUIRE(sources_ledger_at(&sources_other_ledger, sources_other_records,
            LAPISID_BACKEND_SVM, 48, UINT64_C(0xe0000000),
            SOURCES_LEDGER_B_SIZE) == 0);
    sources_reset_map();
    REQUIRE(sources_build_fails_at(&sources_capability, &sources_zones,
            &sources_mtrr, &sources_other_ledger, LAPISID_NPT_MAX_REGIONS,
            LAPISID_STATUS_AUDIT_REQUIRED,
            LAPISID_NPT_SOURCES_LEDGER_NOT_RESERVED, 1) == 0);
    REQUIRE(sources_ledger_at(&sources_other_ledger, sources_other_records,
            LAPISID_BACKEND_SVM, 48, UINT64_C(0x500000000),
            SOURCES_LEDGER_B_SIZE) == 0);
    REQUIRE(sources_build_fails_at(&sources_capability, &sources_zones,
            &sources_mtrr, &sources_other_ledger, LAPISID_NPT_MAX_REGIONS,
            LAPISID_STATUS_AUDIT_REQUIRED,
            LAPISID_NPT_SOURCES_LEDGER_NOT_RESERVED, 1) == 0);
    /* ... undescribed DRAM above the last descriptor; and across TOP_MEM
     * inside one ReservedMemoryType descriptor, whose part above TOP_MEM is
     * in the MMIO zone. */
    REQUIRE(sources_ledger_at(&sources_other_ledger, sources_other_records,
            LAPISID_BACKEND_SVM, 48, UINT64_C(0x300000000),
            SOURCES_LEDGER_B_SIZE) == 0);
    sources_set(23, UINT64_C(0x200010000), UINT64_C(0x300000000), SRC_CONV);
    REQUIRE(sources_build_fails_at(&sources_capability, &sources_zones,
            &sources_mtrr, &sources_other_ledger, LAPISID_NPT_MAX_REGIONS,
            LAPISID_STATUS_AUDIT_REQUIRED,
            LAPISID_NPT_SOURCES_LEDGER_NOT_RESERVED, 1) == 0);
    REQUIRE(sources_ledger_at(&sources_other_ledger, sources_other_records,
            LAPISID_BACKEND_SVM, 48, UINT64_C(0xcfff8000),
            SOURCES_LEDGER_B_SIZE) == 0);
    sources_reset_map();
    sources_set(14, UINT64_C(0xc8000000), UINT64_C(0xd8000000), SRC_RES);
    REQUIRE(sources_build_fails_at(&sources_capability, &sources_zones,
            &sources_mtrr, &sources_other_ledger, LAPISID_NPT_MAX_REGIONS,
            LAPISID_STATUS_AUDIT_REQUIRED,
            LAPISID_NPT_SOURCES_LEDGER_NOT_RESERVED, 1) == 0);
    REQUIRE(sources_ledger_at(&sources_other_ledger, sources_other_records,
            LAPISID_BACKEND_SVM, 48, UINT64_C(0xcfff0000),
            SOURCES_LEDGER_B_SIZE) == 0);
    REQUIRE(sources_build_is_at(&sources_capability, &sources_zones,
            &sources_mtrr, &sources_other_ledger, LAPISID_NPT_MAX_REGIONS,
            (const lapisid_npt_source_range *)0, SOURCES_TEST_RANGES + 1u) == 0);
    /* A descriptor refusal comes before the ledger rule. */
    SOURCES_AUDIT((sources_map[4].type = SRC_NVS, sources_map[12].type = 12u),
                  LAPISID_NPT_SOURCES_TYPE_REFUSED, 12);
    return 0;
}

/* No present byte, and the limit of LAPISID_NPT_MAX_REGIONS ranges. */
static int test_npt_sources_limits(void)
{
    uint32_t pieces;
    uint32_t i;
    REQUIRE(sources_setup() == 0);

    /* Nothing present: UnusableMemory up to 4 GBytes except ledger range A,
     * nothing described from 4 GBytes up but ledger range B. */
    sources_set(0, 0, SOURCES_LEDGER_A, SRC_UNUSABLE);
    sources_set(1, SOURCES_LEDGER_A, SOURCES_LEDGER_A + SOURCES_LEDGER_A_SIZE,
                SRC_RES);
    sources_set(2, SOURCES_LEDGER_A + SOURCES_LEDGER_A_SIZE, ZONES_4G,
                SRC_UNUSABLE);
    sources_set(3, SOURCES_LEDGER_B, SOURCES_LEDGER_B + SOURCES_LEDGER_B_SIZE,
                SRC_RES);
    sources_use(4);
    REQUIRE(sources_build_fails_at(&sources_capability, &sources_zones,
            &sources_mtrr, &sources_ledger, LAPISID_NPT_MAX_REGIONS,
            LAPISID_STATUS_AUDIT_REQUIRED, LAPISID_NPT_SOURCES_NO_RANGE,
            LAPISID_NPT_SOURCES_INDEX_NONE) == 0);
    /* One page of low MMIO left is one range. */
    sources_set(2, SOURCES_LEDGER_A + SOURCES_LEDGER_A_SIZE,
                ZONES_4G - UINT64_C(0x1000), SRC_UNUSABLE);
    REQUIRE(sources_build_is((const lapisid_npt_source_range *)0, 1) == 0);
    REQUIRE(sources_range_is(0, ZONES_4G - UINT64_C(0x1000), UINT64_C(0x1000),
            1, 0) == 0);

    /* Legacy below 1 MByte, then pieces of alternating RAM and
     * ACPIMemoryNVS, then the ledger, then low MMIO in three ranges around
     * the TIS pages and the interrupt range: pieces + 4 ranges. Exactly
     * LAPISID_NPT_MAX_REGIONS build; one more do not, whatever the
     * capacity. */
    for (pieces = LAPISID_NPT_MAX_REGIONS - 4u;
         pieces <= LAPISID_NPT_MAX_REGIONS - 3u; ++pieces) {
        for (i = 0; i < pieces; ++i) {
            const uint64_t start = UINT64_C(0x100000) + UINT64_C(0x1000) * i;
            sources_set(i, start, start + UINT64_C(0x1000),
                        (i & 1u) == 0 ? SRC_CONV : SRC_NVS);
        }
        sources_set(pieces, SOURCES_LEDGER_A,
                    SOURCES_LEDGER_A + SOURCES_LEDGER_A_SIZE, SRC_RES);
        sources_set(pieces + 1u, SOURCES_LEDGER_B,
                    SOURCES_LEDGER_B + SOURCES_LEDGER_B_SIZE, SRC_RES);
        sources_use(pieces + 2u);
        if (pieces + 4u <= LAPISID_NPT_MAX_REGIONS) {
            REQUIRE(sources_build_is((const lapisid_npt_source_range *)0,
                    pieces + 4u) == 0);
            REQUIRE(sources_range_is(0, 0, UINT64_C(0x100000), 3, 0) == 0);
            REQUIRE(sources_range_is(1, UINT64_C(0x100000), UINT64_C(0x1000),
                    7, 1) == 0);
            REQUIRE(sources_range_is(2, UINT64_C(0x101000), UINT64_C(0x1000),
                    3, 0) == 0);
            REQUIRE(memcmp(&sources_out[pieces + 1u], &sources_expected[7],
                           sizeof(sources_expected[0]) * 3u) == 0);
            REQUIRE(sources_build_fails_at(&sources_capability,
                    &sources_zones, &sources_mtrr, &sources_ledger,
                    pieces + 3u, LAPISID_STATUS_UNSUPPORTED,
                    LAPISID_NPT_SOURCES_TOO_MANY_RANGES,
                    LAPISID_NPT_SOURCES_INDEX_NONE) == 0);
        } else {
            REQUIRE(sources_build_fails_at(&sources_capability,
                    &sources_zones, &sources_mtrr, &sources_ledger,
                    SOURCES_OUT_CAPACITY, LAPISID_STATUS_UNSUPPORTED,
                    LAPISID_NPT_SOURCES_TOO_MANY_RANGES,
                    LAPISID_NPT_SOURCES_INDEX_NONE) == 0);
        }
    }

    /* The most descriptors: they join into one RAM range. */
    for (i = 0; i < LAPISID_NPT_SOURCES_MAX_DESCRIPTORS - 2u; ++i) {
        const uint64_t start = UINT64_C(0x100000) + UINT64_C(0x1000) * i;
        sources_set(i, start, start + UINT64_C(0x1000), SRC_CONV);
    }
    sources_set(i, SOURCES_LEDGER_A, SOURCES_LEDGER_A + SOURCES_LEDGER_A_SIZE,
                SRC_RES);
    sources_set(i + 1u, SOURCES_LEDGER_B,
                SOURCES_LEDGER_B + SOURCES_LEDGER_B_SIZE, SRC_RES);
    sources_use(LAPISID_NPT_SOURCES_MAX_DESCRIPTORS);
    REQUIRE(sources_build_is((const lapisid_npt_source_range *)0, 5) == 0);
    REQUIRE(sources_range_is(1, UINT64_C(0x100000),
            UINT64_C(0x1000) * (LAPISID_NPT_SOURCES_MAX_DESCRIPTORS - 2u),
            7, 1) == 0);
    return 0;
}

/* The re-check of a region list. */
static int test_npt_sources_check(void)
{
    static lapisid_npt_region regions[SOURCES_TEST_RANGES];
    uint32_t i;
    REQUIRE(sources_setup() == 0);

    /* The fixture's regions, the sources taken as regions, and another PAT
     * index: all pass. */
    REQUIRE(sources_check_is(LAPISID_STATUS_OK, LAPISID_NPT_SOURCES_OK,
                             LAPISID_NPT_SOURCES_INDEX_NONE) == 0);
    for (i = 0; i < SOURCES_TEST_RANGES; ++i) {
        memset(&regions[i], 0, sizeof(regions[i]));
        regions[i].base = sources_expected[i].base;
        regions[i].size = sources_expected[i].size;
        regions[i].permissions = sources_expected[i].permissions;
        regions[i].writable_executable_audited =
            sources_expected[i].writable_executable_audited;
    }
    REQUIRE(sources_check_is_at(&sources_capability, &sources_zones,
            &sources_mtrr, &sources_ledger, regions, SOURCES_TEST_RANGES,
            LAPISID_STATUS_OK, LAPISID_NPT_SOURCES_OK,
            LAPISID_NPT_SOURCES_INDEX_NONE) == 0);
    sources_regions[0].pat_index = 2;
    REQUIRE(sources_check_is(LAPISID_STATUS_OK, LAPISID_NPT_SOURCES_OK,
                             LAPISID_NPT_SOURCES_INDEX_NONE) == 0);

    /* Shapes: base and size alignment, empty, overlap, the 2^A end (also
     * when base + size wraps), the base above 2^A. */
    sources_reset_regions();
    sources_regions[3].base += UINT64_C(0x800);
    REQUIRE(sources_check_is(LAPISID_STATUS_INVALID_ARGUMENT,
            LAPISID_NPT_SOURCES_REGIONS_INVALID, 3) == 0);
    sources_reset_regions();
    sources_regions[3].size = 0;
    REQUIRE(sources_check_is(LAPISID_STATUS_INVALID_ARGUMENT,
            LAPISID_NPT_SOURCES_REGIONS_INVALID, 3) == 0);
    sources_reset_regions();
    sources_regions[3].size += UINT64_C(0x800);
    REQUIRE(sources_check_is(LAPISID_STATUS_INVALID_ARGUMENT,
            LAPISID_NPT_SOURCES_REGIONS_INVALID, 3) == 0);
    sources_reset_regions();
    sources_regions[5].base -= UINT64_C(0x1000);
    sources_regions[5].size += UINT64_C(0x1000);
    REQUIRE(sources_check_is(LAPISID_STATUS_INVALID_ARGUMENT,
            LAPISID_NPT_SOURCES_REGIONS_INVALID, 5) == 0);
    sources_reset_regions();
    sources_regions[16].size = UINT64_C(0x1000000000000) -
        sources_regions[16].base;
    REQUIRE(sources_check_is(LAPISID_STATUS_AUDIT_REQUIRED,
            LAPISID_NPT_SOURCES_REGIONS_MISMATCH, 16) == 0);
    sources_regions[16].size += UINT64_C(0x1000);
    REQUIRE(sources_check_is(LAPISID_STATUS_INVALID_ARGUMENT,
            LAPISID_NPT_SOURCES_REGIONS_INVALID, 16) == 0);
    sources_regions[16].size = UINT64_C(0) - sources_regions[16].base;
    REQUIRE(sources_check_is(LAPISID_STATUS_INVALID_ARGUMENT,
            LAPISID_NPT_SOURCES_REGIONS_INVALID, 16) == 0);
    sources_regions[16].base = UINT64_C(0x1000000001000);
    sources_regions[16].size = UINT64_C(0x1000);
    REQUIRE(sources_check_is(LAPISID_STATUS_INVALID_ARGUMENT,
            LAPISID_NPT_SOURCES_REGIONS_INVALID, 16) == 0);
    /* Region shapes come before the memory map. */
    sources_regions[16].base = UINT64_C(0x8000);
    sources_regions[16].size = UINT64_C(0x1000);
    sources_map[12].type = 12u;
    REQUIRE(sources_check_is(LAPISID_STATUS_INVALID_ARGUMENT,
            LAPISID_NPT_SOURCES_REGIONS_INVALID, 16) == 0);
    sources_reset_regions();
    REQUIRE(sources_check_is(LAPISID_STATUS_AUDIT_REQUIRED,
            LAPISID_NPT_SOURCES_TYPE_REFUSED, 12) == 0);
    sources_reset_map();

    /* Mismatches: permissions, the audit flag, the READ-only low MMIO. */
    sources_reset_regions();
    sources_regions[6].permissions = 3;
    REQUIRE(sources_check_is(LAPISID_STATUS_AUDIT_REQUIRED,
            LAPISID_NPT_SOURCES_REGIONS_MISMATCH, 6) == 0);
    sources_reset_regions();
    sources_regions[6].writable_executable_audited = 0;
    REQUIRE(sources_check_is(LAPISID_STATUS_AUDIT_REQUIRED,
            LAPISID_NPT_SOURCES_REGIONS_MISMATCH, 6) == 0);
    sources_reset_regions();
    sources_regions[8].writable_executable_audited = 1;
    REQUIRE(sources_check_is(LAPISID_STATUS_AUDIT_REQUIRED,
            LAPISID_NPT_SOURCES_REGIONS_MISMATCH, 8) == 0);
    for (i = 11; i < 15u; ++i) {
        sources_reset_regions();
        sources_regions[i].permissions = 3;
        REQUIRE(sources_check_is(LAPISID_STATUS_AUDIT_REQUIRED,
                LAPISID_NPT_SOURCES_REGIONS_MISMATCH, i) == 0);
    }
    sources_reset_regions();
    sources_regions[1].permissions = 1;
    REQUIRE(sources_check_is(LAPISID_STATUS_AUDIT_REQUIRED,
            LAPISID_NPT_SOURCES_REGIONS_MISMATCH, 1) == 0);
    sources_reset_regions();
    sources_regions[0].permissions = 3;
    sources_regions[0].writable_executable_audited = 0;
    REQUIRE(sources_check_is(LAPISID_STATUS_AUDIT_REQUIRED,
            LAPISID_NPT_SOURCES_REGIONS_MISMATCH, 0) == 0);

    /* A present range left out: the index is the region after the gap, or
     * the region count past the last one. */
    sources_reset_regions();
    memmove(&sources_regions[8], &sources_regions[9],
            sizeof(sources_regions[0]) * (SOURCES_TEST_REGIONS - 9u));
    sources_region_count = SOURCES_TEST_REGIONS - 1u;
    REQUIRE(sources_check_is(LAPISID_STATUS_AUDIT_REQUIRED,
            LAPISID_NPT_SOURCES_REGIONS_MISMATCH, 8) == 0);
    sources_reset_regions();
    sources_regions[16].size -= UINT64_C(0x1000);
    REQUIRE(sources_check_is(LAPISID_STATUS_AUDIT_REQUIRED,
            LAPISID_NPT_SOURCES_REGIONS_MISMATCH, 17) == 0);
    sources_reset_regions();
    sources_regions[0].base += UINT64_C(0x1000);
    sources_regions[0].size -= UINT64_C(0x1000);
    REQUIRE(sources_check_is(LAPISID_STATUS_AUDIT_REQUIRED,
            LAPISID_NPT_SOURCES_REGIONS_MISMATCH, 0) == 0);

    /* Mapped bytes that are cut out or belong to no class: a ledger page,
     * the interrupt range, a TIS page, UnusableMemory, MMIO above
     * TOP_MEM2, the undescribed DRAM a shorter descriptor leaves. */
    sources_reset_regions();
    sources_regions[6].size += UINT64_C(0x1000);
    REQUIRE(sources_check_is(LAPISID_STATUS_AUDIT_REQUIRED,
            LAPISID_NPT_SOURCES_REGIONS_MISMATCH, 6) == 0);
    sources_reset_regions();
    sources_regions[13].size += UINT64_C(0x1000);
    REQUIRE(sources_check_is(LAPISID_STATUS_AUDIT_REQUIRED,
            LAPISID_NPT_SOURCES_REGIONS_MISMATCH, 13) == 0);
    sources_reset_regions();
    sources_regions[12].size += UINT64_C(0x1000);
    REQUIRE(sources_check_is(LAPISID_STATUS_AUDIT_REQUIRED,
            LAPISID_NPT_SOURCES_REGIONS_MISMATCH, 12) == 0);
    sources_reset_regions();
    sources_regions[8].size += UINT64_C(0x1000);
    REQUIRE(sources_check_is(LAPISID_STATUS_AUDIT_REQUIRED,
            LAPISID_NPT_SOURCES_REGIONS_MISMATCH, 8) == 0);
    sources_reset_regions();
    sources_regions[SOURCES_TEST_REGIONS].base = UINT64_C(0x440000000);
    sources_regions[SOURCES_TEST_REGIONS].size = UINT64_C(0x1000);
    sources_regions[SOURCES_TEST_REGIONS].permissions = 3;
    sources_region_count = SOURCES_TEST_REGIONS + 1u;
    REQUIRE(sources_check_is(LAPISID_STATUS_AUDIT_REQUIRED,
            LAPISID_NPT_SOURCES_REGIONS_MISMATCH, 17) == 0);
    sources_reset_regions();
    sources_set(13, UINT64_C(0xb0500000), UINT64_C(0xc7fff000), SRC_CONV);
    REQUIRE(sources_check_is(LAPISID_STATUS_AUDIT_REQUIRED,
            LAPISID_NPT_SOURCES_REGIONS_MISMATCH, 9) == 0);
    sources_reset_map();
    /* A region without permissions over bytes that are not present. */
    sources_reset_regions();
    memmove(&sources_regions[14], &sources_regions[13],
            sizeof(sources_regions[0]) * (SOURCES_TEST_REGIONS - 13u));
    sources_regions[13].base = UINT64_C(0xfed40000);
    sources_regions[13].size = UINT64_C(0x5000);
    sources_regions[13].permissions = 0;
    sources_regions[13].pat_index = 0;
    sources_regions[13].writable_executable_audited = 0;
    sources_region_count = SOURCES_TEST_REGIONS + 1u;
    REQUIRE(sources_check_is(LAPISID_STATUS_AUDIT_REQUIRED,
            LAPISID_NPT_SOURCES_REGIONS_MISMATCH, 13) == 0);

    /* The regions are only read. */
    sources_reset_regions();
    REQUIRE(sources_check_is(LAPISID_STATUS_OK, LAPISID_NPT_SOURCES_OK,
                             LAPISID_NPT_SOURCES_INDEX_NONE) == 0);
    REQUIRE(memcmp(sources_regions, sources_expected_regions,
                   sizeof(sources_expected_regions)) == 0);
    return 0;
}

/* The device cuts: their shapes, their pages taken from every class, the
 * memory under them, the ledger, the most of them, and the check. */
static int test_npt_sources_device_cuts(void)
{
    /* An fTPM's CRB control area in low MMIO and its buffers in
     * ACPIMemoryNVS, and an IOMMU's 512 KBytes below the I/O APIC. */
    static const lapisid_npt_source_range device_expected[16] = {
        {UINT64_C(0x000000000), UINT64_C(0x00009f000), 7, 1, {0, 0, 0, 0, 0, 0}},
        {UINT64_C(0x00009f000), UINT64_C(0x000061000), 3, 0, {0, 0, 0, 0, 0, 0}},
        {UINT64_C(0x000100000), UINT64_C(0x007f00000), 7, 1, {0, 0, 0, 0, 0, 0}},
        {UINT64_C(0x008100000), UINT64_C(0x0a8200000), 7, 1, {0, 0, 0, 0, 0, 0}},
        {UINT64_C(0x0b0300000), UINT64_C(0x000080000), 3, 0, {0, 0, 0, 0, 0, 0}},
        {UINT64_C(0x0b0381000), UINT64_C(0x000001000), 3, 0, {0, 0, 0, 0, 0, 0}},
        {UINT64_C(0x0b0383000), UINT64_C(0x00007d000), 3, 0, {0, 0, 0, 0, 0, 0}},
        {UINT64_C(0x0b0500000), UINT64_C(0x017b00000), 7, 1, {0, 0, 0, 0, 0, 0}},
        {UINT64_C(0x0c8000000), UINT64_C(0x008000000), 3, 0, {0, 0, 0, 0, 0, 0}},
        {UINT64_C(0x0d0000000), UINT64_C(0x02d210000), 1, 0, {0, 0, 0, 0, 0, 0}},
        {UINT64_C(0x0fd211000), UINT64_C(0x00196f000), 1, 0, {0, 0, 0, 0, 0, 0}},
        {UINT64_C(0x0fec00000), UINT64_C(0x000140000), 1, 0, {0, 0, 0, 0, 0, 0}},
        {UINT64_C(0x0fed45000), UINT64_C(0x0000bb000), 1, 0, {0, 0, 0, 0, 0, 0}},
        {UINT64_C(0x0fef00000), UINT64_C(0x001100000), 1, 0, {0, 0, 0, 0, 0, 0}},
        {UINT64_C(0x100000000), UINT64_C(0x100000000), 7, 1, {0, 0, 0, 0, 0, 0}},
        {UINT64_C(0x200010000), UINT64_C(0x23fff0000), 7, 1, {0, 0, 0, 0, 0, 0}}
    };
    static const uint32_t ram_types[] = {
        LAPISID_EFI_LOADER_CODE, LAPISID_EFI_LOADER_DATA,
        LAPISID_EFI_BOOT_SERVICES_CODE, LAPISID_EFI_BOOT_SERVICES_DATA,
        LAPISID_EFI_RUNTIME_SERVICES_CODE, LAPISID_EFI_RUNTIME_SERVICES_DATA,
        LAPISID_EFI_CONVENTIONAL_MEMORY, LAPISID_EFI_ACPI_RECLAIM_MEMORY
    };
    static lapisid_npt_region regions[SOURCES_OUT_CAPACITY];
    lapisid_protected_range ranges[LAPISID_MAX_PROTECTED_RANGES];
    uint32_t count = 0;
    uint32_t i;
    REQUIRE(sizeof(lapisid_npt_device_cut) == 16);
    REQUIRE(sources_setup() == 0);

    /* Rounded outward to 4 KBytes and cut: the control area's 30h bytes
     * from FD210510h; the command and response buffers in one page, then
     * half a page; the IOMMU right up to the I/O APIC. */
    sources_cut(0, UINT64_C(0xfd210510), UINT64_C(0x30));
    sources_cut(1, UINT64_C(0xb0380000), UINT64_C(0x1000));
    sources_cut(2, UINT64_C(0xb0380000), UINT64_C(0x1000));
    sources_cut(3, UINT64_C(0xb0382800), UINT64_C(0x800));
    sources_cut(4, UINT64_C(0xfeb80000), UINT64_C(0x80000));
    sources_cut_count = 5;
    REQUIRE(sources_build_is(device_expected, 16) == 0);
    /* The regions built from them pass the check with the cuts; without
     * them the first page missing is found, and the fixture's regions with
     * them map the first cut page. */
    memset(regions, 0, sizeof(regions));
    REQUIRE(lapisid_npt_regions_build(&sources_capability, &sources_mtrr,
            LAPISID_NPT_HOST_PAT_EXAMPLE, sources_out, 16, regions,
            SOURCES_OUT_CAPACITY, &count) == LAPISID_STATUS_OK);
    REQUIRE(count == 21u);
    REQUIRE(sources_check_is_at(&sources_capability, &sources_zones,
            &sources_mtrr, &sources_ledger, regions, count, LAPISID_STATUS_OK,
            LAPISID_NPT_SOURCES_OK, LAPISID_NPT_SOURCES_INDEX_NONE) == 0);
    sources_cut_count = 0;
    REQUIRE(sources_check_is_at(&sources_capability, &sources_zones,
            &sources_mtrr, &sources_ledger, regions, count,
            LAPISID_STATUS_AUDIT_REQUIRED, LAPISID_NPT_SOURCES_REGIONS_MISMATCH,
            9) == 0);
    sources_cut_count = 5;
    REQUIRE(sources_check_is(LAPISID_STATUS_AUDIT_REQUIRED,
            LAPISID_NPT_SOURCES_REGIONS_MISMATCH, 8) == 0);

    /* Shapes: size 0, a base above 2^52, an end above 2^52, also when base
     * + size wraps; an end at 2^52 is fine, beyond the space. */
    sources_cut_count = 1;
    sources_cut(0, UINT64_C(0xffffffffff000), 0);
    SOURCES_INVALID((void)0, LAPISID_NPT_SOURCES_DEVICE_CUT_MALFORMED, 0);
    sources_cut(0, UINT64_C(0x10000000001000), UINT64_C(0x1000));
    SOURCES_INVALID((void)0, LAPISID_NPT_SOURCES_DEVICE_CUT_MALFORMED, 0);
    sources_cut(0, UINT64_C(0xffffffffff000), UINT64_C(0x1001));
    SOURCES_INVALID((void)0, LAPISID_NPT_SOURCES_DEVICE_CUT_MALFORMED, 0);
    sources_cut(0, 1, UINT64_MAX);
    SOURCES_INVALID((void)0, LAPISID_NPT_SOURCES_DEVICE_CUT_MALFORMED, 0);
    sources_cut(0, UINT64_C(0xffffffffff000), UINT64_C(0x1000));
    sources_reset_map();
    REQUIRE(sources_build_is(sources_expected, SOURCES_TEST_RANGES) == 0);
    sources_cut(0, UINT64_C(0x2000000000000), UINT64_C(0x1000));
    REQUIRE(sources_build_is(sources_expected, SOURCES_TEST_RANGES) == 0);
    /* The first malformed cut is named, after the descriptors' shapes and
     * before any policy check. */
    sources_cut(1, UINT64_C(0x8000), 0);
    sources_cut_count = 2;
    SOURCES_INVALID((void)0, LAPISID_NPT_SOURCES_DEVICE_CUT_MALFORMED, 1);
    SOURCES_INVALID(sources_map[23].page_count = 0,
                    LAPISID_NPT_SOURCES_DESCRIPTOR_MALFORMED, 23);
    SOURCES_INVALID(sources_map[6].physical_start -= UINT64_C(0x1000),
                    LAPISID_NPT_SOURCES_DESCRIPTOR_OVERLAP, 6);
    SOURCES_INVALID(sources_map[12].type = 12u,
                    LAPISID_NPT_SOURCES_DEVICE_CUT_MALFORMED, 1);

    /* Every class loses the pages: legacy, runtime services memory in the
     * RAM class, firmware data; in UnusableMemory nothing changes. */
    sources_reset_map();
    sources_cut(0, UINT64_C(0xa0000), UINT64_C(0x1000));
    sources_cut(1, UINT64_C(0xb0180000), UINT64_C(0x10));
    sources_cut(2, UINT64_C(0xcc000000), UINT64_C(0x1000));
    sources_cut(3, UINT64_C(0xb0400000), UINT64_C(0x1000));
    sources_cut_count = 4;
    REQUIRE(sources_build_is((const lapisid_npt_source_range *)0,
            SOURCES_TEST_RANGES + 3u) == 0);
    REQUIRE(memcmp(sources_out, sources_expected,
                   sizeof(sources_expected[0])) == 0);
    REQUIRE(sources_range_is(1, UINT64_C(0x9f000), UINT64_C(0x1000), 3, 0) == 0);
    REQUIRE(sources_range_is(2, UINT64_C(0xa1000), UINT64_C(0x5f000), 3, 0) == 0);
    REQUIRE(memcmp(&sources_out[3], &sources_expected[2],
                   sizeof(sources_expected[0])) == 0);
    REQUIRE(sources_range_is(4, UINT64_C(0x8100000), UINT64_C(0xa8080000),
            7, 1) == 0);
    REQUIRE(sources_range_is(5, UINT64_C(0xb0181000), UINT64_C(0x17f000),
            7, 1) == 0);
    REQUIRE(memcmp(&sources_out[6], &sources_expected[4],
                   sizeof(sources_expected[0]) * 2u) == 0);
    REQUIRE(sources_range_is(8, UINT64_C(0xc8000000), UINT64_C(0x4000000),
            3, 0) == 0);
    REQUIRE(sources_range_is(9, UINT64_C(0xcc001000), UINT64_C(0x3fff000),
            3, 0) == 0);
    REQUIRE(memcmp(&sources_out[10], &sources_expected[7],
                   sizeof(sources_expected[0]) * 5u) == 0);

    /* RAM under a cut is refused but for RuntimeServicesData; pages that
     * only border such RAM are fine, and one byte more reaches it. */
    sources_cut(0, UINT64_C(0x9200000), UINT64_C(0x10));
    sources_cut_count = 1;
    for (i = 0; i < sizeof(ram_types) / sizeof(ram_types[0]); ++i) {
        sources_reset_map();
        sources_map[7].type = ram_types[i];
        if (ram_types[i] == LAPISID_EFI_RUNTIME_SERVICES_DATA) {
            REQUIRE(sources_build_is((const lapisid_npt_source_range *)0,
                    SOURCES_TEST_RANGES + 1u) == 0);
            REQUIRE(sources_range_is(3, UINT64_C(0x8100000),
                    UINT64_C(0x1100000), 7, 1) == 0);
        } else {
            REQUIRE(sources_both_refuse(LAPISID_STATUS_AUDIT_REQUIRED,
                    LAPISID_NPT_SOURCES_RAM_CUT, 7) == 0);
        }
    }
    sources_cut(0, UINT64_C(0xb0200800), UINT64_C(0x10));
    SOURCES_AUDIT((void)0, LAPISID_NPT_SOURCES_RAM_CUT, 10);
    sources_cut(0, UINT64_C(0xb04ff800), UINT64_C(0x800));
    SOURCES_ACCEPTS((void)0, SOURCES_TEST_RANGES);
    REQUIRE(memcmp(sources_out, sources_expected, sizeof(sources_expected)) == 0);
    sources_cut(0, UINT64_C(0xb04ff800), UINT64_C(0x801));
    SOURCES_AUDIT((void)0, LAPISID_NPT_SOURCES_RAM_CUT, 13);
    sources_cut(0, UINT64_C(0xc7ffffff), 1);
    SOURCES_AUDIT((void)0, LAPISID_NPT_SOURCES_RAM_CUT, 13);
    sources_cut(0, UINT64_C(0xc8000000), 1);
    SOURCES_ACCEPTS((void)0, SOURCES_TEST_RANGES);
    REQUIRE(sources_range_is(6, UINT64_C(0xc8001000), UINT64_C(0x7fff000),
            3, 0) == 0);

    /* A cut's pages may border a ledger range but not meet it; the first
     * such cut is named, after the ledger rule and the descriptors. */
    sources_reset_map();
    sources_set(3, UINT64_C(0x100000), UINT64_C(0x7ff0000), SRC_CONV);
    sources_insert(4, UINT64_C(0x7ff0000), UINT64_C(0x8000000), SRC_RES);
    sources_cut(0, UINT64_C(0x7fff000), UINT64_C(0x1000));
    REQUIRE(sources_build_is((const lapisid_npt_source_range *)0,
            SOURCES_TEST_RANGES + 1u) == 0);
    REQUIRE(sources_range_is(2, UINT64_C(0x100000), UINT64_C(0x7ef0000),
            7, 1) == 0);
    REQUIRE(sources_range_is(3, UINT64_C(0x7ff0000), UINT64_C(0xf000),
            3, 0) == 0);
    REQUIRE(memcmp(&sources_out[4], &sources_expected[3],
                   sizeof(sources_expected[0]) * 9u) == 0);
    sources_cut(0, UINT64_C(0x7fff000), UINT64_C(0x1001));
    REQUIRE(sources_both_refuse(LAPISID_STATUS_AUDIT_REQUIRED,
            LAPISID_NPT_SOURCES_DEVICE_IN_LEDGER, 0) == 0);
    sources_reset_map();
    sources_cut(0, UINT64_C(0xfd210510), UINT64_C(0x30));
    sources_cut(1, UINT64_C(0x200004000), UINT64_C(0x10));
    sources_cut_count = 2;
    REQUIRE(sources_both_refuse(LAPISID_STATUS_AUDIT_REQUIRED,
            LAPISID_NPT_SOURCES_DEVICE_IN_LEDGER, 1) == 0);
    SOURCES_AUDIT(sources_map[4].type = SRC_NVS,
                  LAPISID_NPT_SOURCES_LEDGER_NOT_RESERVED, 0);
    sources_cut(0, UINT64_C(0x9200000), UINT64_C(0x10));
    SOURCES_AUDIT((void)0, LAPISID_NPT_SOURCES_RAM_CUT, 7);

    /* The most cuts: sixteen ledger ranges, the three fixed ones and
     * sixteen device cuts, each one page inside low MMIO. */
    for (i = 0; i < LAPISID_MAX_PROTECTED_RANGES; ++i) {
        ranges[i].base = SOURCES_LEDGER_A + UINT64_C(0x10000) * i;
        ranges[i].size = UINT64_C(0x1000);
    }
    memset(&sources_other_ledger, 0, sizeof(sources_other_ledger));
    REQUIRE(lapisid_page_ledger_initialize(ranges,
            LAPISID_MAX_PROTECTED_RANGES, LAPISID_BACKEND_SVM, 48, 2,
            sources_other_records, NPT_TEST_RECORDS,
            &sources_other_ledger) == LAPISID_STATUS_OK);
    sources_reset_map();
    for (i = 0; i < LAPISID_NPT_SOURCES_MAX_DEVICE_CUTS; ++i)
        sources_cut(i, UINT64_C(0xd0001000) + UINT64_C(0x10000) * i,
                    UINT64_C(0x1000));
    sources_cut_count = LAPISID_NPT_SOURCES_MAX_DEVICE_CUTS;
    REQUIRE(sources_build_is_at(&sources_capability, &sources_zones,
            &sources_mtrr, &sources_other_ledger, LAPISID_NPT_MAX_REGIONS,
            (const lapisid_npt_source_range *)0,
            SOURCES_TEST_RANGES + LAPISID_MAX_PROTECTED_RANGES + 1u +
            LAPISID_NPT_SOURCES_MAX_DEVICE_CUTS) == 0);
    REQUIRE(memcmp(&sources_out[19], &sources_expected[3],
                   sizeof(sources_expected[0]) * 4u) == 0);
    REQUIRE(sources_range_is(23, UINT64_C(0xd0000000), UINT64_C(0x1000),
            1, 0) == 0);
    for (i = 1; i < LAPISID_NPT_SOURCES_MAX_DEVICE_CUTS; ++i)
        REQUIRE(sources_range_is(23u + i,
                UINT64_C(0xd0002000) + UINT64_C(0x10000) * (i - 1u),
                UINT64_C(0xf000), 1, 0) == 0);
    REQUIRE(sources_range_is(39, UINT64_C(0xd00f2000), UINT64_C(0x2ec4e000),
            1, 0) == 0);
    REQUIRE(memcmp(&sources_out[40], &sources_expected[8],
                   sizeof(sources_expected[0]) * 3u) == 0);
    REQUIRE(sources_range_is(43, SOURCES_LEDGER_B, SOURCES_LEDGER_B_SIZE,
            3, 0) == 0);
    REQUIRE(memcmp(&sources_out[44], &sources_expected[11],
                   sizeof(sources_expected[0])) == 0);
    return 0;
}

/* The regions become the first count sources, PAT index 0. */
static void sources_regions_from_out(uint32_t count)
{
    uint32_t i;
    memset(sources_regions, 0, sizeof(sources_regions));
    for (i = 0; i < count; ++i) {
        sources_regions[i].base = sources_out[i].base;
        sources_regions[i].size = sources_out[i].size;
        sources_regions[i].permissions = sources_out[i].permissions;
        sources_regions[i].writable_executable_audited =
            sources_out[i].writable_executable_audited;
    }
    sources_region_count = count;
}

/* Borders the other tests leave open: empty arrays strictly inside another
 * array, the first two descriptors overlapping, descriptors that cross 4
 * GBytes or TOP_MEM2 into the HyperTransport hole, a device cut that starts
 * where a ledger range ends, a region inside bytes that are not present,
 * and check at the largest counts. */
static int test_npt_sources_borders(void)
{
    lapisid_npt_sources_report report;
    uint32_t count = UINT32_C(0x5a5a);
    uint32_t i;
    REQUIRE(sources_setup() == 0);

    /* An empty array strictly inside another overlaps nothing: no device
     * cut 16 bytes into the sources, no source 24 bytes into the
     * descriptors. Both builds fail only for the capacity. */
    REQUIRE(lapisid_npt_sources_build(&sources_capability, &sources_zones,
            &sources_mtrr, &sources_ledger, sources_map, sources_map_count,
            &sources_alias.cuts[1], 0, sources_alias.sources, 4, &count,
            &report) == LAPISID_STATUS_UNSUPPORTED);
    REQUIRE(report.reason == LAPISID_NPT_SOURCES_TOO_MANY_RANGES &&
            count == UINT32_C(0x5a5a));
    REQUIRE(lapisid_npt_sources_build(&sources_capability, &sources_zones,
            &sources_mtrr, &sources_ledger, sources_map, sources_map_count,
            sources_cuts, 0,
            (lapisid_npt_source_range *)(void *)&sources_map[1], 0, &count,
            &report) == LAPISID_STATUS_UNSUPPORTED);
    REQUIRE(report.reason == LAPISID_NPT_SOURCES_TOO_MANY_RANGES &&
            count == UINT32_C(0x5a5a));
    REQUIRE(memcmp(sources_map, sources_map_fixture,
                   sizeof(sources_map_fixture)) == 0);

    /* The second descriptor overlapping the first. */
    SOURCES_INVALID(sources_map[1].physical_start -= UINT64_C(0x1000),
                    LAPISID_NPT_SOURCES_DESCRIPTOR_OVERLAP, 1);

    /* ReservedMemoryType from the MMIO zone across 4 GBytes into DRAM: low
     * MMIO below 4 GBytes, firmware data above. */
    sources_reset_map();
    sources_set(20, UINT64_C(0xff000000), UINT64_C(0x100001000), SRC_RES);
    sources_set(21, UINT64_C(0x100001000), UINT64_C(0x200000000), SRC_CONV);
    REQUIRE(sources_build_is((const lapisid_npt_source_range *)0,
            SOURCES_TEST_RANGES + 1u) == 0);
    REQUIRE(memcmp(sources_out, sources_expected,
                   sizeof(sources_expected[0]) * 10u) == 0);
    REQUIRE(sources_range_is(10, UINT64_C(0x100000000), UINT64_C(0x1000),
            3, 0) == 0);
    REQUIRE(sources_range_is(11, UINT64_C(0x100001000), UINT64_C(0xfffff000),
            7, 1) == 0);
    REQUIRE(memcmp(&sources_out[12], &sources_expected[11],
                   sizeof(sources_expected[0])) == 0);

    /* DRAM up to the HyperTransport hole: ReservedMemoryType across
     * TOP_MEM2 into the hole is firmware data below it and not present in
     * it. */
    zones_set(&sources_zones, ZONES_TEST_TOP_MEM,
              LAPISID_HYPERTRANSPORT_HOLE_BASE, 48);
    sources_reset_map();
    sources_set(SOURCES_TEST_DESCRIPTORS, UINT64_C(0xfcfffff000),
                UINT64_C(0xfd00001000), SRC_RES);
    sources_map_count = SOURCES_TEST_DESCRIPTORS + 1u;
    REQUIRE(sources_build_is((const lapisid_npt_source_range *)0,
            SOURCES_TEST_RANGES + 1u) == 0);
    REQUIRE(memcmp(sources_out, sources_expected,
                   sizeof(sources_expected)) == 0);
    REQUIRE(sources_range_is(SOURCES_TEST_RANGES, UINT64_C(0xfcfffff000),
            UINT64_C(0x1000), 3, 0) == 0);
    zones_set(&sources_zones, ZONES_TEST_TOP_MEM, ZONES_TEST_TOP_MEM2, 48);

    /* A device cut may start where a ledger range ends. */
    sources_reset_map();
    sources_map[5].type = LAPISID_EFI_RUNTIME_SERVICES_DATA;
    sources_cut(0, SOURCES_LEDGER_A + SOURCES_LEDGER_A_SIZE, UINT64_C(0x1000));
    sources_cut_count = 1;
    REQUIRE(sources_build_is((const lapisid_npt_source_range *)0,
            SOURCES_TEST_RANGES) == 0);
    REQUIRE(memcmp(sources_out, sources_expected,
                   sizeof(sources_expected[0]) * 3u) == 0);
    REQUIRE(sources_range_is(3, UINT64_C(0x8101000), UINT64_C(0xa81ff000),
            7, 1) == 0);
    REQUIRE(memcmp(&sources_out[4], &sources_expected[4],
                   sizeof(sources_expected[0]) * 8u) == 0);
    sources_cut_count = 0;

    /* A region that starts inside bytes that are not present. */
    sources_reset_map();
    sources_reset_regions();
    sources_regions[SOURCES_TEST_REGIONS].base = UINT64_C(0x440001000);
    sources_regions[SOURCES_TEST_REGIONS].size = UINT64_C(0x1000);
    sources_regions[SOURCES_TEST_REGIONS].permissions = 3;
    sources_region_count = SOURCES_TEST_REGIONS + 1u;
    REQUIRE(sources_check_is(LAPISID_STATUS_AUDIT_REQUIRED,
            LAPISID_NPT_SOURCES_REGIONS_MISMATCH, SOURCES_TEST_REGIONS) == 0);
    sources_reset_regions();

    /* Check at the largest counts: sixteen device cuts, the most
     * descriptors, the most regions. */
    for (i = 0; i < LAPISID_NPT_SOURCES_MAX_DEVICE_CUTS; ++i)
        sources_cut(i, UINT64_C(0xd0000000) + UINT64_C(0x1000) * i,
                    UINT64_C(0x1000));
    sources_cut_count = LAPISID_NPT_SOURCES_MAX_DEVICE_CUTS;
    REQUIRE(sources_build_is((const lapisid_npt_source_range *)0,
            SOURCES_TEST_RANGES) == 0);
    sources_regions_from_out(SOURCES_TEST_RANGES);
    REQUIRE(sources_check_is(LAPISID_STATUS_OK, LAPISID_NPT_SOURCES_OK,
            LAPISID_NPT_SOURCES_INDEX_NONE) == 0);
    sources_cut_count = 0;
    for (i = 0; i < LAPISID_NPT_SOURCES_MAX_DESCRIPTORS - 2u; ++i) {
        const uint64_t start = UINT64_C(0x100000) + UINT64_C(0x1000) * i;
        sources_set(i, start, start + UINT64_C(0x1000), SRC_CONV);
    }
    sources_set(i, SOURCES_LEDGER_A, SOURCES_LEDGER_A + SOURCES_LEDGER_A_SIZE,
                SRC_RES);
    sources_set(i + 1u, SOURCES_LEDGER_B,
                SOURCES_LEDGER_B + SOURCES_LEDGER_B_SIZE, SRC_RES);
    sources_use(LAPISID_NPT_SOURCES_MAX_DESCRIPTORS);
    REQUIRE(sources_build_is((const lapisid_npt_source_range *)0, 5) == 0);
    sources_regions_from_out(5);
    REQUIRE(sources_check_is(LAPISID_STATUS_OK, LAPISID_NPT_SOURCES_OK,
            LAPISID_NPT_SOURCES_INDEX_NONE) == 0);
    for (i = 0; i < LAPISID_NPT_MAX_REGIONS - 4u; ++i) {
        const uint64_t start = UINT64_C(0x100000) + UINT64_C(0x1000) * i;
        sources_set(i, start, start + UINT64_C(0x1000),
                    (i & 1u) == 0 ? SRC_CONV : SRC_NVS);
    }
    sources_set(i, SOURCES_LEDGER_A, SOURCES_LEDGER_A + SOURCES_LEDGER_A_SIZE,
                SRC_RES);
    sources_set(i + 1u, SOURCES_LEDGER_B,
                SOURCES_LEDGER_B + SOURCES_LEDGER_B_SIZE, SRC_RES);
    sources_use(LAPISID_NPT_MAX_REGIONS - 2u);
    REQUIRE(sources_build_is((const lapisid_npt_source_range *)0,
            LAPISID_NPT_MAX_REGIONS) == 0);
    sources_regions_from_out(LAPISID_NPT_MAX_REGIONS);
    REQUIRE(sources_check_is(LAPISID_STATUS_OK, LAPISID_NPT_SOURCES_OK,
            LAPISID_NPT_SOURCES_INDEX_NONE) == 0);
    return 0;
}

static int test_npt_sources(void)
{
    REQUIRE(test_npt_sources_build() == 0);
    REQUIRE(test_npt_sources_arguments() == 0);
    REQUIRE(test_npt_sources_refusals() == 0);
    REQUIRE(test_npt_sources_limits() == 0);
    REQUIRE(test_npt_sources_check() == 0);
    REQUIRE(test_npt_sources_device_cuts() == 0);
    REQUIRE(test_npt_sources_borders() == 0);
    return 0;
}

/* The design B launch rendezvous (launch_rendezvous.h, docs/18 section
 * 23) over the launch fixture's two LPs: epoch 01020304h, the probe at
 * 7000h (RAM, READ|WRITE|EXECUTE) in a page of its own filled with CCh,
 * three slots (one beyond the two LPs), 4096 slots for the largest group,
 * and the fixture's VMCBs, LP records, host PAT and permission maps. */
#define RV_EPOCH UINT32_C(0x01020304)
#define RV_RIP UINT64_C(0x7000)
#define RV_PROBE_FILL 0xcc
#define RV_SENTINEL 0xa5
#define RV_INVALID_VARIANTS 11u
static lapisid_svm_launch_slot launch_slots[3];
static lapisid_svm_launch_slot launch_many_slots[LAPISID_LP_MAX_COUNT];
static uint8_t launch_probe_page[4096];
static lapisid_svm_launch_rendezvous launch_rv;
static lapisid_svm_msrpm launch_msrpm;
static lapisid_svm_iopm launch_iopm;
static const lapisid_svm_launch_exit rv_probe_exit = {
    UINT64_C(0x81), 0, UINT64_C(0x7000), UINT64_C(0x7003)
};
/* What rv_save keeps: the fixture's VMCBs, the rendezvous, its slots, the
 * first 40 of launch_many_slots (scratch memory for some cases), the probe
 * page, a group and the fixture's LP records. */
static struct {
    lapisid_vmcb vmcbs[2];
    lapisid_svm_launch_rendezvous rv;
    lapisid_svm_launch_slot slots[3];
    lapisid_svm_launch_slot many[40];
    uint8_t probe[4096];
    lapisid_lp_group group;
    lapisid_lp_state states[2];
} rv_before;

static uint64_t rv_word(uint32_t code)
{
    return LAPISID_SVM_LAUNCH_WORD(RV_EPOCH, code);
}

static uint64_t rv_seal(uint32_t lp, uint32_t kind)
{
    return LAPISID_SVM_LAUNCH_SEAL(RV_EPOCH, lp, kind);
}

static uint64_t rv_vmcb_pa(uint32_t lp)
{
    return UINT64_C(0x08020000) + UINT64_C(0x1000) * lp;
}

/* launch_rv over count of slots, the probe at rip in the probe page,
 * which is filled with RV_PROBE_FILL first. */
static int rv_init(lapisid_svm_launch_slot *slots, uint32_t count,
                   uint64_t rip)
{
    memset(launch_probe_page, RV_PROBE_FILL, sizeof(launch_probe_page));
    REQUIRE(lapisid_svm_launch_initialize(&launch_rv, slots, count, RV_EPOCH,
            &launch_probe_page[rip & 0xfffu], rip, launch_pat) ==
            LAPISID_STATUS_OK);
    return 0;
}

/* The payload LP lp reports with kind in these tests: PREPARED and
 * ENTERED its VMCB, PREPARE_FAILED UNSUPPORTED, ENTRY_FAILED AUDIT_REQUIRED
 * with its VMCB and a shutdown exit, CLEANUP_FAILED AUDIT_REQUIRED, ENTERED
 * the probe's exit; zero otherwise. */
static void rv_payload(uint32_t lp, uint32_t kind, uint32_t *status,
                       uint64_t *vmcb_pa, lapisid_svm_launch_exit *exit)
{
    memset(exit, 0, sizeof(*exit));
    *status = LAPISID_STATUS_OK;
    *vmcb_pa = 0;
    if (kind == LAPISID_SVM_LAUNCH_KIND_PREPARED ||
        kind == LAPISID_SVM_LAUNCH_KIND_ENTERED ||
        kind == LAPISID_SVM_LAUNCH_KIND_ENTRY_FAILED)
        *vmcb_pa = rv_vmcb_pa(lp);
    if (kind == LAPISID_SVM_LAUNCH_KIND_PREPARE_FAILED)
        *status = LAPISID_STATUS_UNSUPPORTED;
    if (kind == LAPISID_SVM_LAUNCH_KIND_ENTRY_FAILED ||
        kind == LAPISID_SVM_LAUNCH_KIND_CLEANUP_FAILED)
        *status = LAPISID_STATUS_AUDIT_REQUIRED;
    if (kind == LAPISID_SVM_LAUNCH_KIND_ENTERED)
        *exit = rv_probe_exit;
    if (kind == LAPISID_SVM_LAUNCH_KIND_ENTRY_FAILED) {
        exit->exit_code = UINT64_C(0x7f);
        exit->guest_rip = RV_RIP;
    }
}

/* Writes slot lp of launch_rv as kind with that payload, both seals
 * included, as the LP's publish would leave it. */
static void rv_write(uint32_t lp, uint32_t kind)
{
    lapisid_svm_launch_slot *slot = &launch_rv.slots[lp];
    rv_payload(lp, kind, &slot->status, &slot->vmcb_pa, &slot->exit);
    slot->reserved = 0;
    slot->seal_head = rv_seal(lp, kind);
    slot->seal_tail = slot->seal_head;
}

/* Seals slot lp at both ends with seal, leaving its payload. */
static void rv_seal_both(uint32_t lp, uint64_t seal)
{
    launch_rv.slots[lp].seal_head = seal;
    launch_rv.slots[lp].seal_tail = seal;
}

static int rv_has_exit(uint32_t kind)
{
    return kind == LAPISID_SVM_LAUNCH_KIND_ENTERED ||
        kind == LAPISID_SVM_LAUNCH_KIND_ENTRY_FAILED;
}

/* LP lp publishes kind with that payload. */
static lapisid_status rv_publish(uint32_t lp, uint32_t kind)
{
    lapisid_svm_launch_exit exit;
    uint32_t status;
    uint64_t vmcb_pa;
    rv_payload(lp, kind, &status, &vmcb_pa, &exit);
    return lapisid_svm_launch_publish(&launch_rv, lp,
            (lapisid_svm_launch_kind)kind, (lapisid_status)status, vmcb_pa,
            rv_has_exit(kind) ? &exit : (const lapisid_svm_launch_exit *)0);
}

/* Slot lp holds exactly kind with that payload. */
static int rv_slot_is(uint32_t lp, uint32_t kind)
{
    const lapisid_svm_launch_slot *slot = &launch_rv.slots[lp];
    lapisid_svm_launch_exit exit;
    uint32_t status;
    uint64_t vmcb_pa;
    rv_payload(lp, kind, &status, &vmcb_pa, &exit);
    REQUIRE(slot->seal_head == rv_seal(lp, kind) &&
            slot->seal_tail == rv_seal(lp, kind));
    REQUIRE(slot->status == status && slot->reserved == 0 &&
            slot->vmcb_pa == vmcb_pa);
    REQUIRE(slot->exit.exit_code == exit.exit_code &&
            slot->exit.exit_int_info == exit.exit_int_info &&
            slot->exit.guest_rip == exit.guest_rip &&
            slot->exit.next_rip == exit.next_rip);
    return 0;
}

static void rv_save(const lapisid_lp_group *group)
{
    memcpy(rv_before.vmcbs, launch_vmcbs, sizeof(launch_vmcbs));
    memcpy(&rv_before.rv, &launch_rv, sizeof(launch_rv));
    memcpy(rv_before.slots, launch_slots, sizeof(launch_slots));
    memcpy(rv_before.many, launch_many_slots, sizeof(rv_before.many));
    memcpy(rv_before.probe, launch_probe_page, sizeof(launch_probe_page));
    if (group != (const lapisid_lp_group *)0)
        memcpy(&rv_before.group, group, sizeof(*group));
    memcpy(rv_before.states, launch_states, sizeof(launch_states));
}

/* Since rv_save nothing changed, but in group, when recorded is not OK, the
 * failure record: failed_lp and recorded with the group ROLLBACK_REQUIRED,
 * unless it had failed before and keeps its first failure. */
static int rv_after(const lapisid_lp_group *group, lapisid_status recorded,
                    uint32_t failed_lp)
{
    if (group != (const lapisid_lp_group *)0) {
        lapisid_lp_group expected;
        memcpy(&expected, &rv_before.group, sizeof(expected));
        if (recorded != LAPISID_STATUS_OK &&
            expected.phase == LAPISID_LP_GROUP_PREPARING) {
            expected.phase = LAPISID_LP_GROUP_ROLLBACK_REQUIRED;
            expected.failed_logical_processor = failed_lp;
            expected.launch_failure = recorded;
        }
        REQUIRE(memcmp(group, &expected, sizeof(expected)) == 0);
    }
    REQUIRE(memcmp(rv_before.vmcbs, launch_vmcbs, sizeof(launch_vmcbs)) == 0);
    REQUIRE(memcmp(&rv_before.rv, &launch_rv, sizeof(launch_rv)) == 0);
    REQUIRE(memcmp(rv_before.slots, launch_slots, sizeof(launch_slots)) == 0);
    REQUIRE(memcmp(rv_before.many, launch_many_slots,
                   sizeof(rv_before.many)) == 0);
    REQUIRE(memcmp(rv_before.probe, launch_probe_page,
                   sizeof(launch_probe_page)) == 0);
    REQUIRE(memcmp(rv_before.states, launch_states,
                   sizeof(launch_states)) == 0);
    return 0;
}

/* A copy of launch_rv that initialize could not have written, in one way
 * per variant: no slots, slots 8 bytes off, LP count 0 or 4097, epoch 0,
 * no probe bytes, the probe RIP below the minimum (at a page offset the
 * probe fits at), above the maximum or two bytes before a page end, and a
 * PAT byte of 02h or 08h. */
static void rv_invalid(uint32_t variant, lapisid_svm_launch_rendezvous *copy)
{
    memcpy(copy, &launch_rv, sizeof(*copy));
    if (variant == 0u)
        copy->slots = (lapisid_svm_launch_slot *)0;
    else if (variant == 1u)
        copy->slots = (lapisid_svm_launch_slot *)(void *)
            ((uint8_t *)launch_rv.slots + 8);
    else if (variant == 2u)
        copy->logical_processor_count = 0;
    else if (variant == 3u)
        copy->logical_processor_count = LAPISID_LP_MAX_COUNT + 1u;
    else if (variant == 4u)
        copy->epoch = 0;
    else if (variant == 5u)
        copy->probe_code = (uint8_t *)0;
    else if (variant == 6u)
        copy->probe_rip = UINT64_C(0xffd);
    else if (variant == 7u)
        copy->probe_rip = UINT64_C(0xfffffffd);
    else if (variant == 8u)
        copy->probe_rip = UINT64_C(0x7ffe);
    else if (variant == 9u)
        copy->host_pat = (launch_pat & ~UINT64_C(0xff00)) | UINT64_C(0x0200);
    else
        copy->host_pat = (launch_pat & ~UINT64_C(0xff)) | UINT64_C(0x08);
}

/* A rendezvous and a slot array at offset bytes into launch_many_slots,
 * the scratch memory of the overlap cases. */
static lapisid_svm_launch_rendezvous *rv_scratch_rv(uint32_t offset)
{
    return (lapisid_svm_launch_rendezvous *)(void *)
        ((uint8_t *)launch_many_slots + offset);
}

static lapisid_svm_launch_slot *rv_scratch_slots(uint32_t offset)
{
    return (lapisid_svm_launch_slot *)(void *)
        ((uint8_t *)launch_many_slots + offset);
}

static void *rv_scratch_at(uint32_t offset)
{
    return (void *)((uint8_t *)launch_many_slots + offset);
}

/* A rendezvous at byte 1024 of the scratch memory over two slots at byte
 * 2048, for placing a caller's output on either side of it; NULL if
 * initialize refuses. */
static lapisid_svm_launch_rendezvous *rv_scratch(void)
{
    lapisid_svm_launch_rendezvous *rv = rv_scratch_rv(1024);
    if (lapisid_svm_launch_initialize(rv, rv_scratch_slots(2048), 2,
            RV_EPOCH, launch_probe_page, RV_RIP, launch_pat) !=
        LAPISID_STATUS_OK)
        return (lapisid_svm_launch_rendezvous *)0;
    return rv;
}

static int test_svm_launch_layout(void)
{
    static const uint32_t codes[4] = {
        LAPISID_SVM_LAUNCH_WORD_COLLECTING, LAPISID_SVM_LAUNCH_WORD_RELEASE,
        LAPISID_SVM_LAUNCH_WORD_COMMIT, LAPISID_SVM_LAUNCH_WORD_ABORT
    };
    static const uint32_t distances[6] = {4, 4, 8, 8, 4, 4};
    uint32_t i;
    uint32_t j;
    uint32_t k = 0;
    REQUIRE(sizeof(lapisid_svm_launch_exit) == 32 &&
            offsetof(lapisid_svm_launch_exit, exit_code) == 0x00 &&
            offsetof(lapisid_svm_launch_exit, exit_int_info) == 0x08 &&
            offsetof(lapisid_svm_launch_exit, guest_rip) == 0x10 &&
            offsetof(lapisid_svm_launch_exit, next_rip) == 0x18);
    REQUIRE(sizeof(lapisid_svm_launch_slot) == 64 &&
            _Alignof(lapisid_svm_launch_slot) == 64 &&
            offsetof(lapisid_svm_launch_slot, seal_head) == 0x00 &&
            offsetof(lapisid_svm_launch_slot, status) == 0x08 &&
            offsetof(lapisid_svm_launch_slot, reserved) == 0x0c &&
            offsetof(lapisid_svm_launch_slot, vmcb_pa) == 0x10 &&
            offsetof(lapisid_svm_launch_slot, exit) == 0x18 &&
            offsetof(lapisid_svm_launch_slot, seal_tail) == 0x38);
    REQUIRE(sizeof(lapisid_svm_launch_rendezvous) == 48 &&
            offsetof(lapisid_svm_launch_rendezvous, slots) == 0x00 &&
            offsetof(lapisid_svm_launch_rendezvous, decision) == 0x08 &&
            offsetof(lapisid_svm_launch_rendezvous, probe_code) == 0x10 &&
            offsetof(lapisid_svm_launch_rendezvous, probe_rip) == 0x18 &&
            offsetof(lapisid_svm_launch_rendezvous, host_pat) == 0x20 &&
            offsetof(lapisid_svm_launch_rendezvous,
                     logical_processor_count) == 0x28 &&
            offsetof(lapisid_svm_launch_rendezvous, epoch) == 0x2c);
    REQUIRE(sizeof(lapisid_svm_launch_view) == 56 &&
            offsetof(lapisid_svm_launch_view, exit) == 0x00 &&
            offsetof(lapisid_svm_launch_view, vmcb_pa) == 0x20 &&
            offsetof(lapisid_svm_launch_view, kind) == 0x28 &&
            offsetof(lapisid_svm_launch_view, status) == 0x2c &&
            offsetof(lapisid_svm_launch_view, verdict) == 0x30 &&
            offsetof(lapisid_svm_launch_view, reserved) == 0x34);
    REQUIRE(sizeof(lapisid_svm_launch_progress) == 16 &&
            offsetof(lapisid_svm_launch_progress, verdict) == 0x0 &&
            offsetof(lapisid_svm_launch_progress, published_ok) == 0x4 &&
            offsetof(lapisid_svm_launch_progress,
                     failed_logical_processor) == 0x8 &&
            offsetof(lapisid_svm_launch_progress, failure) == 0xc);
    REQUIRE(sizeof(lapisid_svm_launch_host_view) == 32 &&
            offsetof(lapisid_svm_launch_host_view, efer) == 0x00 &&
            offsetof(lapisid_svm_launch_host_view, cr4) == 0x08 &&
            offsetof(lapisid_svm_launch_host_view, pat) == 0x10 &&
            offsetof(lapisid_svm_launch_host_view, vm_hsave_pa) == 0x18);
    REQUIRE(LAPISID_SVM_LAUNCH_SEAL(UINT32_C(0x01020304), 4095u, 7u) ==
            UINT64_C(0x01020304000fff07) &&
            LAPISID_SVM_LAUNCH_SEAL(UINT32_C(0xffffffff), 0u, 1u) ==
            UINT64_C(0xffffffff00000001));
    REQUIRE(LAPISID_SVM_LAUNCH_WORD(1u, 0x3cu) ==
            UINT64_C(0x000000010000003c) &&
            LAPISID_SVM_LAUNCH_WORD(UINT32_C(0xffffffff), 0xc3u) ==
            UINT64_C(0xffffffff000000c3));
    REQUIRE(codes[0] == 0x3c && codes[1] == 0x5a && codes[2] == 0xa5 &&
            codes[3] == 0xc3);
    for (i = 0; i < 4u; ++i) {
        for (j = i + 1u; j < 4u; ++j) {
            uint32_t bits = codes[i] ^ codes[j];
            uint32_t count = 0;
            while (bits != 0) {
                count += bits & 1u;
                bits >>= 1;
            }
            REQUIRE(count == distances[k]);
            ++k;
        }
    }
    REQUIRE(LAPISID_SVM_LAUNCH_PROBE_RIP_MIN == UINT64_C(0x1000) &&
            LAPISID_SVM_LAUNCH_PROBE_RIP_MAX == UINT64_C(0xfffffffc) &&
            LAPISID_SVM_LAUNCH_PROBE_OFFSET_MAX == UINT64_C(0xffd) &&
            LAPISID_SVM_EXIT_VMMCALL == UINT64_C(0x81) &&
            LAPISID_SVM_EXITINTINFO_VALID == UINT64_C(0x80000000) &&
            LAPISID_SVM_LAUNCH_PA_LIMIT == UINT64_C(0x0010000000000000) &&
            LAPISID_EFER_NXE == UINT64_C(0x800) &&
            LAPISID_CR4_LA57 == UINT64_C(0x1000));
    REQUIRE(LAPISID_SVM_LAUNCH_KIND_EMPTY == 1 &&
            LAPISID_SVM_LAUNCH_KIND_PREPARED == 2 &&
            LAPISID_SVM_LAUNCH_KIND_PREPARE_FAILED == 3 &&
            LAPISID_SVM_LAUNCH_KIND_ENTERED == 4 &&
            LAPISID_SVM_LAUNCH_KIND_ENTRY_FAILED == 5 &&
            LAPISID_SVM_LAUNCH_KIND_CLEANED == 6 &&
            LAPISID_SVM_LAUNCH_KIND_CLEANUP_FAILED == 7);
    REQUIRE(LAPISID_SVM_LAUNCH_STAGE_PREPARE == 1 &&
            LAPISID_SVM_LAUNCH_STAGE_ENTRY == 2 &&
            LAPISID_SVM_LAUNCH_STAGE_CLEANED == 3 &&
            LAPISID_SVM_LAUNCH_SLOT_UNPUBLISHED == 1 &&
            LAPISID_SVM_LAUNCH_SLOT_PUBLISHED_OK == 2 &&
            LAPISID_SVM_LAUNCH_SLOT_PUBLISHED_FAILED == 3 &&
            LAPISID_SVM_LAUNCH_SLOT_MALFORMED == 4);
    REQUIRE(LAPISID_SVM_LAUNCH_WAIT_CONTINUE == 1 &&
            LAPISID_SVM_LAUNCH_WAIT_COMPLETE == 2 &&
            LAPISID_SVM_LAUNCH_WAIT_EXPIRED == 3 &&
            LAPISID_SVM_LAUNCH_WAIT_FAILED == 4 &&
            LAPISID_SVM_LAUNCH_AT_RELEASE == 1 &&
            LAPISID_SVM_LAUNCH_AT_COMMIT == 2 &&
            LAPISID_SVM_LAUNCH_AT_ABORT == 3 &&
            LAPISID_SVM_LAUNCH_ACT_WAIT == 1 &&
            LAPISID_SVM_LAUNCH_ACT_PROCEED == 2 &&
            LAPISID_SVM_LAUNCH_ACT_ABORT == 3);
    return 0;
}

/* initialize refuses these arguments and writes nothing. */
static int rv_init_refused(lapisid_svm_launch_rendezvous *rv,
                           lapisid_svm_launch_slot *slots, uint32_t count,
                           uint32_t epoch, uint8_t *probe, uint64_t rip,
                           uint64_t pat)
{
    rv_save((const lapisid_lp_group *)0);
    REQUIRE(lapisid_svm_launch_initialize(rv, slots, count, epoch, probe, rip,
            pat) == LAPISID_STATUS_INVALID_ARGUMENT);
    return rv_after((const lapisid_lp_group *)0, LAPISID_STATUS_OK, 0);
}

static int rv_init_accepted(lapisid_svm_launch_rendezvous *rv,
                            lapisid_svm_launch_slot *slots, uint32_t count,
                            uint8_t *probe, uint64_t rip, uint64_t pat)
{
    REQUIRE(lapisid_svm_launch_initialize(rv, slots, count, RV_EPOCH, probe,
            rip, pat) == LAPISID_STATUS_OK);
    REQUIRE(rv->slots == slots && rv->probe_code == probe &&
            rv->probe_rip == rip && rv->host_pat == pat &&
            rv->logical_processor_count == count && rv->epoch == RV_EPOCH &&
            rv->decision == UINT64_C(0x010203040000003c));
    return 0;
}

static int test_svm_launch_initialize(void)
{
    /* Below the minimum with a page offset the probe fits at (0 and
     * FFDh), its bytes across a page end (FFFh, 1FFEh) and above the
     * maximum (FFFF_FFFDh, 1_0000_0000h). */
    static const uint64_t bad_rips[6] = {
        UINT64_C(0x0), UINT64_C(0xffd), UINT64_C(0xfff), UINT64_C(0x1ffe),
        UINT64_C(0xfffffffd), UINT64_C(0x100000000)
    };
    static const uint64_t good_rips[3] = {
        UINT64_C(0x1000), UINT64_C(0x1ffd), UINT64_C(0xfffffffc)
    };
    static const uint8_t bad_types[4] = {0x02, 0x03, 0x08, 0x86};
    static const uint8_t good_types[6] = {0x00, 0x01, 0x04, 0x05, 0x06, 0x07};
    lapisid_svm_launch_rendezvous *const rv = &launch_rv;
    uint8_t *const probe = launch_probe_page;
    uint8_t *const scratch = (uint8_t *)launch_many_slots;
    uint32_t i;
    uint32_t j;
    memset(launch_slots, RV_SENTINEL, sizeof(launch_slots));
    memset(&launch_rv, RV_SENTINEL, sizeof(launch_rv));
    memset(launch_many_slots, 0, sizeof(launch_many_slots));
    memset(launch_probe_page, RV_PROBE_FILL, sizeof(launch_probe_page));
    /* Each refusal, in the order section 23.5 gives, writes nothing. */
    REQUIRE(rv_init_refused((lapisid_svm_launch_rendezvous *)0, launch_slots,
            2, RV_EPOCH, probe, RV_RIP, launch_pat) == 0);
    REQUIRE(rv_init_refused(rv, (lapisid_svm_launch_slot *)0, 2, RV_EPOCH,
            probe, RV_RIP, launch_pat) == 0);
    REQUIRE(rv_init_refused(rv, launch_slots, 2, RV_EPOCH, (uint8_t *)0,
            RV_RIP, launch_pat) == 0);
    REQUIRE(rv_init_refused(rv, launch_slots, 0, RV_EPOCH, probe, RV_RIP,
            launch_pat) == 0);
    REQUIRE(rv_init_refused(rv, launch_many_slots, LAPISID_LP_MAX_COUNT + 1u,
            RV_EPOCH, probe, RV_RIP, launch_pat) == 0);
    REQUIRE(rv_init_refused(rv, launch_slots, 2, 0, probe, RV_RIP,
            launch_pat) == 0);
    REQUIRE(rv_init_refused(rv, (lapisid_svm_launch_slot *)(void *)
            ((uint8_t *)launch_slots + 8), 2, RV_EPOCH, probe, RV_RIP,
            launch_pat) == 0);
    for (i = 0; i < 6u; ++i)
        REQUIRE(rv_init_refused(rv, launch_slots, 2, RV_EPOCH,
                &probe[bad_rips[i] & 0xfffu], bad_rips[i], launch_pat) == 0);
    for (i = 0; i < 8u; ++i) {
        for (j = 0; j < 4u; ++j) {
            const uint64_t pat = (launch_pat & ~(UINT64_C(0xff) << (8u * i))) |
                ((uint64_t)bad_types[j] << (8u * i));
            REQUIRE(rv_init_refused(rv, launch_slots, 2, RV_EPOCH, probe,
                    RV_RIP, pat) == 0);
        }
    }
    REQUIRE(rv_init_refused(rv, launch_slots, 2, RV_EPOCH, probe, RV_RIP,
            ~UINT64_C(0)) == 0);
    /* Overlaps among the slot array, *rv and the probe bytes, at either
     * end, and the adjacent placements, which are accepted. */
    REQUIRE(rv_init_refused((lapisid_svm_launch_rendezvous *)(void *)
            &launch_slots[1], launch_slots, 2, RV_EPOCH, probe, RV_RIP,
            launch_pat) == 0);
    REQUIRE(rv_init_refused(rv_scratch_rv(1016), rv_scratch_slots(896), 2,
            RV_EPOCH, probe, RV_RIP, launch_pat) == 0);
    REQUIRE(rv_init_accepted(rv_scratch_rv(1024), rv_scratch_slots(896), 2,
            probe, RV_RIP, launch_pat) == 0);
    REQUIRE(rv_init_refused(rv_scratch_rv(1048), rv_scratch_slots(1088), 2,
            RV_EPOCH, probe, RV_RIP, launch_pat) == 0);
    REQUIRE(rv_init_accepted(rv_scratch_rv(1040), rv_scratch_slots(1088), 2,
            probe, RV_RIP, launch_pat) == 0);
    REQUIRE(rv_init_refused(rv, launch_slots, 2, RV_EPOCH,
            (uint8_t *)&launch_slots[0] + 61, RV_RIP, launch_pat) == 0);
    REQUIRE(rv_init_refused(rv, launch_slots, 2, RV_EPOCH,
            (uint8_t *)&launch_slots[2] - 1, RV_RIP, launch_pat) == 0);
    REQUIRE(rv_init_accepted(rv, launch_slots, 2, (uint8_t *)&launch_slots[2],
            RV_RIP, launch_pat) == 0);
    REQUIRE(rv_init_refused(rv, rv_scratch_slots(2048), 1, RV_EPOCH,
            &scratch[2046], RV_RIP, launch_pat) == 0);
    REQUIRE(rv_init_accepted(rv, rv_scratch_slots(2048), 1, &scratch[2045],
            RV_RIP, launch_pat) == 0);
    REQUIRE(rv_init_refused(rv_scratch_rv(1024), launch_slots, 2, RV_EPOCH,
            &scratch[1024 + 47], RV_RIP, launch_pat) == 0);
    REQUIRE(rv_init_accepted(rv_scratch_rv(1024), launch_slots, 2,
            &scratch[1024 + 48], RV_RIP, launch_pat) == 0);
    REQUIRE(rv_init_refused(rv_scratch_rv(1024), launch_slots, 2, RV_EPOCH,
            &scratch[1022], RV_RIP, launch_pat) == 0);
    REQUIRE(rv_init_accepted(rv_scratch_rv(1024), launch_slots, 2,
            &scratch[1021], RV_RIP, launch_pat) == 0);
    REQUIRE(rv_init_accepted((lapisid_svm_launch_rendezvous *)(void *)
            &launch_slots[2], launch_slots, 2, probe, RV_RIP,
            launch_pat) == 0);
    /* The accepted probe placements and memory types. */
    for (i = 0; i < 3u; ++i)
        REQUIRE(rv_init_accepted(rv, launch_slots, 2,
                &probe[good_rips[i] & 0xfffu], good_rips[i], launch_pat) == 0);
    for (i = 0; i < 6u; ++i)
        REQUIRE(rv_init_accepted(rv, launch_slots, 2, probe, RV_RIP,
                UINT64_C(0x0101010101010101) * (uint64_t)good_types[i]) == 0);
    REQUIRE(rv_init_accepted(rv, launch_many_slots, LAPISID_LP_MAX_COUNT,
            probe, RV_RIP, launch_pat) == 0);
    /* The fixture's: both slots EMPTY with a zero payload, the slot beyond
     * them and the probe page untouched. */
    memset(launch_slots, RV_SENTINEL, sizeof(launch_slots));
    memset(launch_probe_page, RV_PROBE_FILL, sizeof(launch_probe_page));
    REQUIRE(rv_init_accepted(rv, launch_slots, 2, probe, RV_RIP,
            launch_pat) == 0);
    REQUIRE(launch_slots[0].seal_head == UINT64_C(0x0102030400000001) &&
            launch_slots[0].seal_tail == UINT64_C(0x0102030400000001) &&
            launch_slots[1].seal_head == UINT64_C(0x0102030400000101) &&
            launch_slots[1].seal_tail == UINT64_C(0x0102030400000101));
    REQUIRE(rv_slot_is(0, LAPISID_SVM_LAUNCH_KIND_EMPTY) == 0 &&
            rv_slot_is(1, LAPISID_SVM_LAUNCH_KIND_EMPTY) == 0);
    REQUIRE(sources_bytes_are(&launch_slots[2], sizeof(launch_slots[2]),
                              RV_SENTINEL));
    REQUIRE(sources_bytes_are(launch_probe_page, sizeof(launch_probe_page),
                              RV_PROBE_FILL));
    return 0;
}

/* publish with these arguments returns status; a refusal writes
 * nothing. */
static int rv_publish_is(uint32_t lp, uint32_t kind, uint32_t status,
                         uint64_t vmcb_pa,
                         const lapisid_svm_launch_exit *exit,
                         lapisid_status expected)
{
    rv_save((const lapisid_lp_group *)0);
    REQUIRE(lapisid_svm_launch_publish(&launch_rv, lp,
            (lapisid_svm_launch_kind)kind, (lapisid_status)status, vmcb_pa,
            exit) == expected);
    if (expected != LAPISID_STATUS_OK)
        return rv_after((const lapisid_lp_group *)0, LAPISID_STATUS_OK, 0);
    return 0;
}

static int test_svm_launch_publish(void)
{
    /* allowed[previous - 1][kind - 2]: PREPARED, PREPARE_FAILED, ENTERED,
     * ENTRY_FAILED, CLEANED, CLEANUP_FAILED. */
    static const uint8_t allowed[7][6] = {
        {1, 1, 0, 0, 1, 1}, /* EMPTY */
        {0, 0, 1, 1, 1, 1}, /* PREPARED */
        {0, 0, 0, 0, 1, 1}, /* PREPARE_FAILED */
        {0, 0, 0, 0, 1, 1}, /* ENTERED */
        {0, 0, 0, 0, 1, 1}, /* ENTRY_FAILED */
        {0, 0, 0, 0, 0, 0}, /* CLEANED */
        {0, 0, 0, 0, 0, 0}  /* CLEANUP_FAILED */
    };
    /* A payload that breaks one rule of its kind (section 23.5). */
    typedef struct {
        uint32_t kind;
        uint32_t status;
        uint64_t vmcb_pa;
        uint32_t with_exit;
        lapisid_svm_launch_exit exit;
    } bad_payload;
    static const bad_payload bad[] = {
        {2, 1, 0x08020000, 0, {0, 0, 0, 0}},
        {2, 0, 0, 0, {0, 0, 0, 0}},
        {2, 0, 0x08020001, 0, {0, 0, 0, 0}},
        {2, 0, UINT64_C(0x0010000000000000), 0, {0, 0, 0, 0}},
        {2, 0, 0x08020000, 1, {0, 0, 0, 0}},
        {3, 0, 0, 0, {0, 0, 0, 0}},
        {3, 2, 0, 0, {0, 0, 0, 0}},
        {3, 5, 0, 0, {0, 0, 0, 0}},
        {3, 6, 0, 0, {0, 0, 0, 0}},
        {3, 3, 0x08020000, 0, {0, 0, 0, 0}},
        {3, 3, 0, 1, {0, 0, 0, 0}},
        {4, 1, 0x08020000, 1, {0x81, 0, 0x7000, 0x7003}},
        {4, 0, 0, 1, {0x81, 0, 0x7000, 0x7003}},
        {4, 0, 0x08020001, 1, {0x81, 0, 0x7000, 0x7003}},
        {4, 0, UINT64_C(0x0010000000000000), 1, {0x81, 0, 0x7000, 0x7003}},
        {4, 0, 0x08020000, 0, {0, 0, 0, 0}},
        {4, 0, 0x08020000, 1, {0x80, 0, 0x7000, 0x7003}},
        {4, 0, 0x08020000, 1, {UINT64_C(0x100000081), 0, 0x7000, 0x7003}},
        {4, 0, 0x08020000, 1, {~UINT64_C(0), 0, 0x7000, 0x7003}},
        {4, 0, 0x08020000, 1, {0x81, 0x80000000, 0x7000, 0x7003}},
        {4, 0, 0x08020000, 1, {0x81, 0, 0x7001, 0x7003}},
        {4, 0, 0x08020000, 1, {0x81, 0, 0x7000, 0x7002}},
        {4, 0, 0x08020000, 1, {0x81, 0, 0x7000, 0x7004}},
        {5, 0, 0x08020000, 1, {0x7f, 0, 0x7000, 0}},
        {5, 2, 0x08020000, 1, {0x7f, 0, 0x7000, 0}},
        {5, 5, 0x08020000, 1, {0x7f, 0, 0x7000, 0}},
        {5, 4, 0, 1, {0x7f, 0, 0x7000, 0}},
        {5, 4, 0x08020001, 1, {0x7f, 0, 0x7000, 0}},
        {5, 4, UINT64_C(0x0010000000000000), 1, {0x7f, 0, 0x7000, 0}},
        {5, 4, 0x08020000, 0, {0, 0, 0, 0}},
        {6, 1, 0, 0, {0, 0, 0, 0}},
        {6, 0, 0x08020000, 0, {0, 0, 0, 0}},
        {6, 0, 0, 1, {0, 0, 0, 0}},
        {7, 0, 0, 0, {0, 0, 0, 0}},
        {7, 2, 0, 0, {0, 0, 0, 0}},
        {7, 5, 0, 0, {0, 0, 0, 0}},
        {7, 4, 0x08020000, 0, {0, 0, 0, 0}},
        {7, 4, 0, 1, {0, 0, 0, 0}},
        /* Aligned to 2 KBytes but not to 4 KBytes. */
        {2, 0, 0x08020800, 0, {0, 0, 0, 0}},
        {4, 0, 0x08020800, 1, {0x81, 0, 0x7000, 0x7003}},
        {5, 4, 0x08020800, 1, {0x7f, 0, 0x7000, 0}}
    };
    static const lapisid_svm_launch_exit accepted_exits[3] = {
        {0x81, 2, 0x7000, 0x7003},
        {0x81, UINT64_C(0xffffffff7fffffff), 0x7000, 0x7003},
        {0x7f, 0x80000b0d, 0x7001, 0}
    };
    lapisid_svm_launch_rendezvous copy;
    uint32_t previous;
    uint32_t kind;
    uint32_t i;
    /* The exact image of every kind, along each path. */
    REQUIRE(rv_init(launch_slots, 2, RV_RIP) == 0);
    REQUIRE(rv_publish(0, LAPISID_SVM_LAUNCH_KIND_PREPARED) ==
            LAPISID_STATUS_OK && rv_slot_is(0, 2) == 0);
    REQUIRE(rv_publish(0, LAPISID_SVM_LAUNCH_KIND_ENTERED) ==
            LAPISID_STATUS_OK && rv_slot_is(0, 4) == 0);
    REQUIRE(rv_publish(0, LAPISID_SVM_LAUNCH_KIND_CLEANED) ==
            LAPISID_STATUS_OK && rv_slot_is(0, 6) == 0);
    REQUIRE(rv_publish(1, LAPISID_SVM_LAUNCH_KIND_PREPARE_FAILED) ==
            LAPISID_STATUS_OK && rv_slot_is(1, 3) == 0);
    REQUIRE(rv_publish(1, LAPISID_SVM_LAUNCH_KIND_CLEANUP_FAILED) ==
            LAPISID_STATUS_OK && rv_slot_is(1, 7) == 0);
    REQUIRE(rv_init(launch_slots, 2, RV_RIP) == 0);
    REQUIRE(rv_publish(1, LAPISID_SVM_LAUNCH_KIND_PREPARED) ==
            LAPISID_STATUS_OK && rv_slot_is(1, 2) == 0);
    REQUIRE(rv_publish(1, LAPISID_SVM_LAUNCH_KIND_ENTRY_FAILED) ==
            LAPISID_STATUS_OK && rv_slot_is(1, 5) == 0 &&
            rv_slot_is(0, 1) == 0);
    /* Every edge of the predecessor table on LP 1. */
    for (previous = 1; previous <= 7u; ++previous) {
        for (kind = 2; kind <= 7u; ++kind) {
            REQUIRE(rv_init(launch_slots, 2, RV_RIP) == 0);
            rv_write(1, previous);
            rv_save((const lapisid_lp_group *)0);
            if (allowed[previous - 1u][kind - 2u] != 0) {
                REQUIRE(rv_publish(1, kind) == LAPISID_STATUS_OK);
                REQUIRE(rv_slot_is(1, kind) == 0 && rv_slot_is(0, 1) == 0);
            } else {
                REQUIRE(rv_publish(1, kind) == LAPISID_STATUS_AUDIT_REQUIRED);
                REQUIRE(rv_after((const lapisid_lp_group *)0,
                                 LAPISID_STATUS_OK, 0) == 0);
            }
        }
    }
    /* Every payload rule, from a slot the kind may follow. */
    for (i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i) {
        REQUIRE(rv_init(launch_slots, 2, RV_RIP) == 0);
        if (bad[i].kind >= LAPISID_SVM_LAUNCH_KIND_ENTERED)
            rv_write(0, LAPISID_SVM_LAUNCH_KIND_PREPARED);
        REQUIRE(rv_publish_is(0, bad[i].kind, bad[i].status, bad[i].vmcb_pa,
                bad[i].with_exit != 0 ? &bad[i].exit :
                (const lapisid_svm_launch_exit *)0,
                LAPISID_STATUS_INVALID_ARGUMENT) == 0);
    }
    for (i = 0; i < 3u; ++i) {
        REQUIRE(rv_init(launch_slots, 2, RV_RIP) == 0);
        rv_write(0, LAPISID_SVM_LAUNCH_KIND_PREPARED);
        REQUIRE(rv_publish_is(0, i < 2u ? 4u : 5u, i < 2u ? 0u : 1u,
                0x08020000, &accepted_exits[i], LAPISID_STATUS_OK) == 0);
        REQUIRE(launch_slots[0].exit.exit_code ==
                accepted_exits[i].exit_code &&
                launch_slots[0].exit.exit_int_info ==
                accepted_exits[i].exit_int_info &&
                launch_slots[0].exit.guest_rip ==
                accepted_exits[i].guest_rip &&
                launch_slots[0].exit.next_rip == accepted_exits[i].next_rip &&
                launch_slots[0].status == (i < 2u ? 0u : 1u));
    }
    /* Arguments: the kind, the LP, the rendezvous, the exit pointer. */
    REQUIRE(rv_init(launch_slots, 2, RV_RIP) == 0);
    REQUIRE(rv_publish_is(0, 0, 0, 0, (const lapisid_svm_launch_exit *)0,
            LAPISID_STATUS_INVALID_ARGUMENT) == 0);
    REQUIRE(rv_publish_is(0, 1, 0, 0, (const lapisid_svm_launch_exit *)0,
            LAPISID_STATUS_INVALID_ARGUMENT) == 0);
    REQUIRE(rv_publish_is(0, 8, 0, 0, (const lapisid_svm_launch_exit *)0,
            LAPISID_STATUS_INVALID_ARGUMENT) == 0);
    REQUIRE(rv_publish_is(2, 2, 0, 0x08022000,
            (const lapisid_svm_launch_exit *)0,
            LAPISID_STATUS_INVALID_ARGUMENT) == 0);
    rv_save((const lapisid_lp_group *)0);
    REQUIRE(lapisid_svm_launch_publish((const lapisid_svm_launch_rendezvous *)0,
            0, LAPISID_SVM_LAUNCH_KIND_PREPARED, LAPISID_STATUS_OK,
            0x08020000, (const lapisid_svm_launch_exit *)0) ==
            LAPISID_STATUS_INVALID_ARGUMENT);
    for (i = 0; i < RV_INVALID_VARIANTS; ++i) {
        rv_invalid(i, &copy);
        REQUIRE(lapisid_svm_launch_publish(&copy, 0,
                LAPISID_SVM_LAUNCH_KIND_PREPARED, LAPISID_STATUS_OK,
                0x08020000, (const lapisid_svm_launch_exit *)0) ==
                LAPISID_STATUS_INVALID_ARGUMENT);
    }
    REQUIRE(rv_after((const lapisid_lp_group *)0, LAPISID_STATUS_OK, 0) == 0);
    /* The exit inside the slot array or overlapping either end of it, and
     * adjacent to it, which is accepted. Each refused exit reads as the
     * probe's, so that only its placement refuses it. */
    REQUIRE(rv_init(launch_slots, 2, RV_RIP) == 0);
    rv_write(0, LAPISID_SVM_LAUNCH_KIND_PREPARED);
    memcpy(&launch_slots[1].exit, &rv_probe_exit, sizeof(rv_probe_exit));
    REQUIRE(rv_publish_is(0, 4, 0, 0x08020000, &launch_slots[1].exit,
            LAPISID_STATUS_INVALID_ARGUMENT) == 0);
    memcpy((uint8_t *)&launch_slots[2] - 8, &rv_probe_exit,
           sizeof(rv_probe_exit));
    REQUIRE(rv_publish_is(0, 4, 0, 0x08020000,
            (const lapisid_svm_launch_exit *)(const void *)
            ((const uint8_t *)&launch_slots[2] - 8),
            LAPISID_STATUS_INVALID_ARGUMENT) == 0);
    memcpy(&launch_slots[2], &rv_probe_exit, sizeof(rv_probe_exit));
    REQUIRE(rv_publish_is(0, 4, 0, 0x08020000,
            (const lapisid_svm_launch_exit *)(const void *)&launch_slots[2],
            LAPISID_STATUS_OK) == 0);
    REQUIRE(rv_slot_is(0, LAPISID_SVM_LAUNCH_KIND_ENTERED) == 0);
    REQUIRE(rv_init(&launch_many_slots[1], 2, RV_RIP) == 0);
    rv_write(0, LAPISID_SVM_LAUNCH_KIND_PREPARED);
    memcpy((uint8_t *)&launch_many_slots[1] - 24, &rv_probe_exit,
           sizeof(rv_probe_exit));
    REQUIRE(rv_publish_is(0, 4, 0, 0x08020000,
            (const lapisid_svm_launch_exit *)(const void *)
            ((const uint8_t *)&launch_many_slots[1] - 24),
            LAPISID_STATUS_INVALID_ARGUMENT) == 0);
    rv_write(0, LAPISID_SVM_LAUNCH_KIND_PREPARED);
    memcpy((uint8_t *)&launch_many_slots[1] - 32, &rv_probe_exit,
           sizeof(rv_probe_exit));
    REQUIRE(rv_publish_is(0, 4, 0, 0x08020000,
            (const lapisid_svm_launch_exit *)(const void *)
            ((const uint8_t *)&launch_many_slots[1] - 32),
            LAPISID_STATUS_OK) == 0);
    REQUIRE(rv_slot_is(0, LAPISID_SVM_LAUNCH_KIND_ENTERED) == 0);
    /* The own slot: torn, of another epoch, LP or kind (81h included,
     * whose low bits are EMPTY), or with a payload that does not fit its
     * kind. */
    for (i = 0; i < 10u; ++i) {
        REQUIRE(rv_init(launch_slots, 2, RV_RIP) == 0);
        if (i == 0u)
            launch_slots[0].seal_tail = rv_seal(0, 2);
        else if (i == 1u)
            launch_slots[0].seal_head = rv_seal(0, 2);
        else if (i == 2u)
            rv_seal_both(0, LAPISID_SVM_LAUNCH_SEAL(RV_EPOCH - 1u, 0, 1));
        else if (i == 3u)
            rv_seal_both(0, rv_seal(1, 1));
        else if (i == 4u)
            rv_seal_both(0, rv_seal(0, 1) | (UINT64_C(1) << 20));
        else if (i == 5u)
            rv_seal_both(0, rv_seal(0, 0));
        else if (i == 6u)
            rv_seal_both(0, rv_seal(0, 8));
        else if (i == 7u)
            launch_slots[0].status = LAPISID_STATUS_INVALID_ARGUMENT;
        else if (i == 8u)
            launch_slots[0].reserved = 1;
        else
            rv_seal_both(0, rv_seal(0, 0x81));
        REQUIRE(rv_publish_is(0, 2, 0, 0x08020000,
                (const lapisid_svm_launch_exit *)0,
                LAPISID_STATUS_AUDIT_REQUIRED) == 0);
    }
    /* The payload rules come before the own slot: a payload that breaks
     * its kind's rule over a slot it may not follow is INVALID_ARGUMENT. */
    REQUIRE(rv_init(launch_slots, 2, RV_RIP) == 0);
    rv_write(0, LAPISID_SVM_LAUNCH_KIND_CLEANED);
    REQUIRE(rv_publish_is(0, 2, 1, 0x08020000,
            (const lapisid_svm_launch_exit *)0,
            LAPISID_STATUS_INVALID_ARGUMENT) == 0);
    return 0;
}

/* classify of slot lp at stage gives the payload of payload_kind (none for
 * 0), kind and verdict, and writes nothing else. */
static int rv_view_is(uint32_t lp, uint32_t stage, uint32_t payload_kind,
                      uint32_t kind, uint32_t verdict)
{
    lapisid_svm_launch_view view;
    lapisid_svm_launch_exit exit;
    uint32_t status = 0;
    uint64_t vmcb_pa = 0;
    memset(&exit, 0, sizeof(exit));
    if (payload_kind != 0)
        rv_payload(lp, payload_kind, &status, &vmcb_pa, &exit);
    memset(&view, RV_SENTINEL, sizeof(view));
    rv_save((const lapisid_lp_group *)0);
    REQUIRE(lapisid_svm_launch_classify(&launch_rv, lp,
            (lapisid_svm_launch_stage)stage, &view) == LAPISID_STATUS_OK);
    REQUIRE(view.kind == kind && view.verdict == verdict &&
            view.reserved == 0 && view.status == status &&
            view.vmcb_pa == vmcb_pa &&
            view.exit.exit_code == exit.exit_code &&
            view.exit.exit_int_info == exit.exit_int_info &&
            view.exit.guest_rip == exit.guest_rip &&
            view.exit.next_rip == exit.next_rip);
    return rv_after((const lapisid_lp_group *)0, LAPISID_STATUS_OK, 0);
}

/* classify refuses and writes nothing the fixture holds; a view of the
 * caller's own the caller checks. */
static int rv_classify_refused(const lapisid_svm_launch_rendezvous *rv,
                               uint32_t lp, uint32_t stage,
                               lapisid_svm_launch_view *view)
{
    rv_save((const lapisid_lp_group *)0);
    REQUIRE(lapisid_svm_launch_classify(rv, lp,
            (lapisid_svm_launch_stage)stage, view) ==
            LAPISID_STATUS_INVALID_ARGUMENT);
    return rv_after((const lapisid_lp_group *)0, LAPISID_STATUS_OK, 0);
}

/* Every payload field of slot lp nonzero, as a torn read may see it. */
static void rv_scramble(uint32_t lp)
{
    lapisid_svm_launch_slot *slot = &launch_rv.slots[lp];
    slot->status = LAPISID_STATUS_AUDIT_REQUIRED;
    slot->reserved = 1;
    slot->vmcb_pa = rv_vmcb_pa(lp);
    slot->exit.exit_code = UINT64_C(0x7f);
    slot->exit.exit_int_info = UINT64_C(0x80000b0d);
    slot->exit.guest_rip = RV_RIP + 1u;
    slot->exit.next_rip = RV_RIP + 4u;
}

/* classify of slot 0 at stage gives kind with the verdict MALFORMED. */
static int rv_malformed_is(uint32_t stage, uint32_t kind)
{
    lapisid_svm_launch_view view;
    REQUIRE(lapisid_svm_launch_classify(&launch_rv, 0,
            (lapisid_svm_launch_stage)stage, &view) == LAPISID_STATUS_OK);
    REQUIRE(view.kind == kind &&
            view.verdict == LAPISID_SVM_LAUNCH_SLOT_MALFORMED);
    return 0;
}

static int test_svm_launch_classify(void)
{
    /* verdicts[kind - 1][stage - 1] */
    static const uint32_t verdicts[7][3] = {
        {1, 4, 1}, {2, 1, 1}, {3, 4, 1}, {4, 2, 1}, {4, 3, 1}, {4, 4, 2},
        {4, 4, 3}
    };
    lapisid_svm_launch_rendezvous copy;
    lapisid_svm_launch_rendezvous *scratch;
    lapisid_svm_launch_view view;
    uint32_t kind;
    uint32_t stage;
    uint32_t i;
    REQUIRE(rv_init(launch_slots, 2, RV_RIP) == 0);
    for (kind = 1; kind <= 7u; ++kind) {
        rv_write(1, kind);
        for (stage = 1; stage <= 3u; ++stage)
            REQUIRE(rv_view_is(1, stage, kind, kind,
                               verdicts[kind - 1u][stage - 1u]) == 0);
    }
    for (stage = 1; stage <= 3u; ++stage) {
        /* Torn either way: UNPUBLISHED with a zero view, whatever the
         * payload held. */
        rv_write(0, LAPISID_SVM_LAUNCH_KIND_ENTERED);
        rv_scramble(0);
        launch_slots[0].seal_tail = rv_seal(0, 2);
        REQUIRE(rv_view_is(0, stage, 0, 0, 1) == 0);
        rv_write(0, LAPISID_SVM_LAUNCH_KIND_ENTERED);
        rv_scramble(0);
        launch_slots[0].seal_head = rv_seal(0, 6);
        REQUIRE(rv_view_is(0, stage, 0, 0, 1) == 0);
        /* Malformed seals: kind 0, the payload as read. */
        for (i = 0; i < 7u; ++i) {
            const uint64_t prepared = rv_seal(0, 2);
            const uint64_t seals[7] = {
                LAPISID_SVM_LAUNCH_SEAL(RV_EPOCH + 1u, 0, 2),
                LAPISID_SVM_LAUNCH_SEAL(RV_EPOCH - 1u, 0, 2),
                rv_seal(1, 2), prepared | (UINT64_C(1) << 20),
                prepared | (UINT64_C(1) << 31), rv_seal(0, 0), rv_seal(0, 8)
            };
            rv_write(0, LAPISID_SVM_LAUNCH_KIND_PREPARED);
            rv_seal_both(0, seals[i]);
            REQUIRE(rv_view_is(0, stage, 2, 0, 4) == 0);
        }
        /* The whole kind byte decides: 12h and 82h, whose low bits are
         * PREPARED, are malformed too. */
        rv_write(0, LAPISID_SVM_LAUNCH_KIND_PREPARED);
        rv_seal_both(0, rv_seal(0, 0x12));
        REQUIRE(rv_view_is(0, stage, 2, 0, 4) == 0);
        rv_write(0, LAPISID_SVM_LAUNCH_KIND_PREPARED);
        rv_seal_both(0, rv_seal(0, 0x82));
        REQUIRE(rv_view_is(0, stage, 2, 0, 4) == 0);
        /* Payloads that do not fit their kind: MALFORMED with the kind. */
        rv_write(0, LAPISID_SVM_LAUNCH_KIND_EMPTY);
        launch_slots[0].reserved = 1;
        REQUIRE(lapisid_svm_launch_classify(&launch_rv, 0,
                (lapisid_svm_launch_stage)stage, &view) ==
                LAPISID_STATUS_OK && view.kind == 1 && view.verdict == 4);
        rv_write(0, LAPISID_SVM_LAUNCH_KIND_PREPARE_FAILED);
        launch_slots[0].status = LAPISID_STATUS_NOT_INITIALIZED;
        REQUIRE(lapisid_svm_launch_classify(&launch_rv, 0,
                (lapisid_svm_launch_stage)stage, &view) ==
                LAPISID_STATUS_OK && view.kind == 3 && view.verdict == 4 &&
                view.status == 2);
        rv_write(0, LAPISID_SVM_LAUNCH_KIND_ENTRY_FAILED);
        launch_slots[0].status = LAPISID_STATUS_BOOT_NOT_AVAILABLE;
        REQUIRE(lapisid_svm_launch_classify(&launch_rv, 0,
                (lapisid_svm_launch_stage)stage, &view) ==
                LAPISID_STATUS_OK && view.kind == 5 && view.verdict == 4 &&
                view.status == 5);
        rv_write(0, LAPISID_SVM_LAUNCH_KIND_ENTERED);
        launch_slots[0].exit.exit_code = 0x7f;
        REQUIRE(lapisid_svm_launch_classify(&launch_rv, 0,
                (lapisid_svm_launch_stage)stage, &view) ==
                LAPISID_STATUS_OK && view.kind == 4 && view.verdict == 4 &&
                view.exit.exit_code == 0x7f);
        rv_write(0, LAPISID_SVM_LAUNCH_KIND_CLEANED);
        launch_slots[0].vmcb_pa = 0x08020000;
        REQUIRE(lapisid_svm_launch_classify(&launch_rv, 0,
                (lapisid_svm_launch_stage)stage, &view) ==
                LAPISID_STATUS_OK && view.kind == 6 && view.verdict == 4);
        /* An exit in a kind that carries none, one field at a time. */
        rv_write(0, LAPISID_SVM_LAUNCH_KIND_CLEANED);
        launch_slots[0].exit.exit_code = LAPISID_SVM_EXIT_VMMCALL;
        REQUIRE(rv_malformed_is(stage, 6) == 0);
        rv_write(0, LAPISID_SVM_LAUNCH_KIND_PREPARED);
        launch_slots[0].exit.exit_int_info = 1;
        REQUIRE(rv_malformed_is(stage, 2) == 0);
        rv_write(0, LAPISID_SVM_LAUNCH_KIND_PREPARE_FAILED);
        launch_slots[0].exit.guest_rip = RV_RIP;
        REQUIRE(rv_malformed_is(stage, 3) == 0);
        rv_write(0, LAPISID_SVM_LAUNCH_KIND_EMPTY);
        launch_slots[0].exit.next_rip = RV_RIP + 3u;
        REQUIRE(rv_malformed_is(stage, 1) == 0);
        rv_write(0, LAPISID_SVM_LAUNCH_KIND_CLEANUP_FAILED);
        launch_slots[0].exit.exit_code = 1;
        REQUIRE(rv_malformed_is(stage, 7) == 0);
    }
    /* Refusals leave the view alone. */
    REQUIRE(rv_init(launch_slots, 2, RV_RIP) == 0);
    memset(&view, RV_SENTINEL, sizeof(view));
    REQUIRE(rv_classify_refused((const lapisid_svm_launch_rendezvous *)0, 0, 1,
            &view) == 0);
    REQUIRE(rv_classify_refused(&launch_rv, 0, 1,
            (lapisid_svm_launch_view *)0) == 0);
    for (i = 0; i < RV_INVALID_VARIANTS; ++i) {
        rv_invalid(i, &copy);
        REQUIRE(rv_classify_refused(&copy, 0, 1, &view) == 0);
    }
    REQUIRE(rv_classify_refused(&launch_rv, 2, 1, &view) == 0);
    REQUIRE(rv_classify_refused(&launch_rv, 0, 0, &view) == 0);
    REQUIRE(rv_classify_refused(&launch_rv, 0, 4, &view) == 0);
    REQUIRE(rv_classify_refused(&launch_rv, 0, 1,
            (lapisid_svm_launch_view *)(void *)&launch_rv) == 0);
    REQUIRE(rv_classify_refused(&launch_rv, 0, 1,
            (lapisid_svm_launch_view *)(void *)
            ((uint8_t *)&launch_slots[2] - 8)) == 0);
    REQUIRE(rv_classify_refused(&launch_rv, 0, 1,
            (lapisid_svm_launch_view *)(void *)&launch_slots[0]) == 0);
    REQUIRE(sources_bytes_are(&view, sizeof(view), RV_SENTINEL));
    /* A view just past the slot array is outside it. */
    REQUIRE(lapisid_svm_launch_classify(&launch_rv, 1,
            LAPISID_SVM_LAUNCH_STAGE_PREPARE,
            (lapisid_svm_launch_view *)(void *)&launch_slots[2]) ==
            LAPISID_STATUS_OK);
    /* Views on either side of a rendezvous and just before its slot array:
     * eight bytes of overlap are refused, adjacent views accepted. */
    scratch = rv_scratch();
    REQUIRE(scratch != (lapisid_svm_launch_rendezvous *)0);
    REQUIRE(rv_classify_refused(scratch, 0, 1, rv_scratch_at(1024 - 48)) == 0);
    REQUIRE(rv_classify_refused(scratch, 0, 1, rv_scratch_at(1024 + 40)) == 0);
    REQUIRE(rv_classify_refused(scratch, 0, 1, rv_scratch_at(2048 - 48)) == 0);
    REQUIRE(lapisid_svm_launch_classify(scratch, 0,
            LAPISID_SVM_LAUNCH_STAGE_PREPARE, rv_scratch_at(1024 - 56)) ==
            LAPISID_STATUS_OK);
    REQUIRE(lapisid_svm_launch_classify(scratch, 0,
            LAPISID_SVM_LAUNCH_STAGE_PREPARE, rv_scratch_at(1024 + 48)) ==
            LAPISID_STATUS_OK);
    REQUIRE(lapisid_svm_launch_classify(scratch, 0,
            LAPISID_SVM_LAUNCH_STAGE_PREPARE, rv_scratch_at(2048 - 56)) ==
            LAPISID_STATUS_OK);
    return 0;
}

/* The fixture's slot kind for each verdict at each stage, [stage - 1]
 * [verdict - 1]; 0 stands for a malformed seal. */
static const uint32_t rv_kind_for[3][4] = {
    {1, 2, 3, 4},
    {2, 4, 5, 1},
    {4, 6, 7, 0}
};

/* Writes slot lp of launch_rv to get verdict at stage. A failed report
 * holds UNSUPPORTED at PREPARE and INVALID_ARGUMENT otherwise. */
static void rv_write_verdict(uint32_t lp, uint32_t stage, uint32_t verdict)
{
    const uint32_t kind = rv_kind_for[stage - 1u][verdict - 1u];
    rv_write(lp, kind == 0u ? 1u : kind);
    if (kind == 0u)
        rv_seal_both(lp, rv_seal(lp, 9));
    if (verdict == 3u && stage != 1u)
        launch_rv.slots[lp].status = LAPISID_STATUS_INVALID_ARGUMENT;
}

/* With slots 0..2 at verdicts v0, v1 and v2 for stage, one wait pass at now
 * against deadline 100 gives verdict, published_ok, failed_lp and failure,
 * and writes nothing else. */
static int rv_wait_is(uint32_t stage, uint32_t v0, uint32_t v1, uint32_t v2,
                      uint64_t now, uint32_t verdict, uint32_t published_ok,
                      uint32_t failed_lp, uint32_t failure)
{
    lapisid_svm_launch_progress progress;
    rv_write_verdict(0, stage, v0);
    rv_write_verdict(1, stage, v1);
    rv_write_verdict(2, stage, v2);
    memset(&progress, RV_SENTINEL, sizeof(progress));
    rv_save((const lapisid_lp_group *)0);
    REQUIRE(lapisid_svm_launch_wait(&launch_rv, (lapisid_svm_launch_stage)stage,
            now, 100, &progress) == LAPISID_STATUS_OK);
    REQUIRE(progress.verdict == verdict &&
            progress.published_ok == published_ok &&
            progress.failed_logical_processor == failed_lp &&
            progress.failure == failure);
    return rv_after((const lapisid_lp_group *)0, LAPISID_STATUS_OK, 0);
}

static int rv_wait_refused(const lapisid_svm_launch_rendezvous *rv,
                           uint32_t stage,
                           lapisid_svm_launch_progress *progress)
{
    rv_save((const lapisid_lp_group *)0);
    REQUIRE(lapisid_svm_launch_wait(rv, (lapisid_svm_launch_stage)stage, 0, 1,
            progress) == LAPISID_STATUS_INVALID_ARGUMENT);
    return rv_after((const lapisid_lp_group *)0, LAPISID_STATUS_OK, 0);
}

static int test_svm_launch_wait(void)
{
    const uint32_t unknown = LAPISID_LP_INDEX_UNKNOWN;
    lapisid_svm_launch_rendezvous copy;
    lapisid_svm_launch_rendezvous *scratch;
    lapisid_svm_launch_progress progress;
    uint32_t stage;
    uint32_t i;
    REQUIRE(rv_init(launch_slots, 3, RV_RIP) == 0);
    for (stage = 1; stage <= 3u; ++stage) {
        const uint32_t failure = stage == 1u ? 3u : 1u;
        REQUIRE(rv_wait_is(stage, 1, 1, 1, 99, 1, 0, unknown, 0) == 0);
        REQUIRE(rv_wait_is(stage, 1, 1, 1, 100, 3, 0, 0, 2) == 0);
        REQUIRE(rv_wait_is(stage, 1, 1, 1, 101, 3, 0, 0, 2) == 0);
        REQUIRE(rv_wait_is(stage, 2, 1, 2, 99, 1, 2, unknown, 0) == 0);
        REQUIRE(rv_wait_is(stage, 2, 1, 2, 100, 3, 2, 1, 2) == 0);
        REQUIRE(rv_wait_is(stage, 2, 1, 1, 100, 3, 1, 1, 2) == 0);
        REQUIRE(rv_wait_is(stage, 1, 2, 2, 100, 3, 2, 0, 2) == 0);
        REQUIRE(rv_wait_is(stage, 2, 2, 2, 0, 2, 3, unknown, 0) == 0);
        REQUIRE(rv_wait_is(stage, 2, 2, 2, 200, 2, 3, unknown, 0) == 0);
        REQUIRE(rv_wait_is(stage, 2, 1, 3, 0, 4, 1, 2, failure) == 0);
        REQUIRE(rv_wait_is(stage, 2, 1, 3, 200, 4, 1, 2, failure) == 0);
        REQUIRE(rv_wait_is(stage, 2, 4, 3, 0, 4, 1, 1, 4) == 0);
        REQUIRE(rv_wait_is(stage, 1, 3, 3, 0, 4, 0, 1, failure) == 0);
        REQUIRE(rv_wait_is(stage, 4, 1, 1, 200, 4, 0, 0, 4) == 0);
        REQUIRE(rv_wait_is(stage, 2, 3, 4, 0, 4, 1, 1, failure) == 0);
        /* Every slot is classified: published_ok still counts the slots
         * after the first failing one. */
        REQUIRE(rv_wait_is(stage, 4, 2, 2, 0, 4, 2, 0, 4) == 0);
        REQUIRE(rv_wait_is(stage, 3, 2, 2, 0, 4, 2, 0, failure) == 0);
    }
    /* Refusals leave the progress alone. */
    memset(&progress, RV_SENTINEL, sizeof(progress));
    REQUIRE(rv_wait_refused((const lapisid_svm_launch_rendezvous *)0, 1,
            &progress) == 0);
    REQUIRE(rv_wait_refused(&launch_rv, 1,
            (lapisid_svm_launch_progress *)0) == 0);
    for (i = 0; i < RV_INVALID_VARIANTS; ++i) {
        rv_invalid(i, &copy);
        REQUIRE(rv_wait_refused(&copy, 1, &progress) == 0);
    }
    REQUIRE(rv_wait_refused(&launch_rv, 0, &progress) == 0);
    REQUIRE(rv_wait_refused(&launch_rv, 4, &progress) == 0);
    REQUIRE(rv_wait_refused(&launch_rv, 1,
            (lapisid_svm_launch_progress *)(void *)
            ((uint8_t *)&launch_rv + 32)) == 0);
    REQUIRE(rv_wait_refused(&launch_rv, 1,
            (lapisid_svm_launch_progress *)(void *)&launch_slots[2]) == 0);
    REQUIRE(sources_bytes_are(&progress, sizeof(progress), RV_SENTINEL));
    REQUIRE(rv_init(launch_slots, 2, RV_RIP) == 0);
    REQUIRE(lapisid_svm_launch_wait(&launch_rv,
            LAPISID_SVM_LAUNCH_STAGE_PREPARE, 0, 1,
            (lapisid_svm_launch_progress *)(void *)&launch_slots[2]) ==
            LAPISID_STATUS_OK);
    /* Progress records on either side of a rendezvous and just before its
     * slot array: eight bytes of overlap, and four (the least a 4-byte
     * aligned record can have), are refused; adjacency is accepted. */
    scratch = rv_scratch();
    REQUIRE(scratch != (lapisid_svm_launch_rendezvous *)0);
    REQUIRE(rv_wait_refused(scratch, 1, rv_scratch_at(1024 - 8)) == 0);
    REQUIRE(rv_wait_refused(scratch, 1, rv_scratch_at(1024 + 40)) == 0);
    REQUIRE(rv_wait_refused(scratch, 1, rv_scratch_at(2048 - 8)) == 0);
    REQUIRE(rv_wait_refused(scratch, 1, rv_scratch_at(1024 - 12)) == 0);
    REQUIRE(rv_wait_refused(scratch, 1, rv_scratch_at(1024 + 44)) == 0);
    REQUIRE(rv_wait_refused(scratch, 1, rv_scratch_at(2048 - 12)) == 0);
    REQUIRE(lapisid_svm_launch_wait(scratch, LAPISID_SVM_LAUNCH_STAGE_PREPARE,
            0, 1, rv_scratch_at(1024 - 16)) == LAPISID_STATUS_OK);
    REQUIRE(lapisid_svm_launch_wait(scratch, LAPISID_SVM_LAUNCH_STAGE_PREPARE,
            0, 1, rv_scratch_at(1024 + 48)) == LAPISID_STATUS_OK);
    REQUIRE(lapisid_svm_launch_wait(scratch, LAPISID_SVM_LAUNCH_STAGE_PREPARE,
            0, 1, rv_scratch_at(2048 - 16)) == LAPISID_STATUS_OK);
    return 0;
}

static int test_svm_launch_lp_decision(void)
{
    const uint64_t e = (uint64_t)RV_EPOCH << 32;
    const uint64_t words[11] = {
        rv_word(0x3c), rv_word(0x5a), rv_word(0xa5), rv_word(0xc3),
        LAPISID_SVM_LAUNCH_WORD(RV_EPOCH + 1u, 0xc3u),
        LAPISID_SVM_LAUNCH_WORD(RV_EPOCH - 1u, 0xa5u),
        e | 0x3du, e | 0xe5u, e | 0x1c3u, 0, ~UINT64_C(0)
    };
    /* expected[point - 1][word]: 1 WAIT, 2 PROCEED, 3 ABORT. */
    static const uint8_t expected[3][11] = {
        {1, 2, 1, 3, 1, 1, 1, 1, 1, 1, 1},
        {1, 1, 2, 3, 1, 1, 1, 1, 1, 1, 1},
        {1, 1, 1, 3, 1, 1, 1, 1, 1, 1, 1}
    };
    lapisid_svm_launch_rendezvous copy;
    uint32_t point;
    uint32_t w;
    uint32_t i;
    REQUIRE(rv_init(launch_slots, 2, RV_RIP) == 0);
    for (w = 0; w < 11u; ++w) {
        launch_rv.decision = words[w];
        rv_save((const lapisid_lp_group *)0);
        for (point = 0; point <= 4u; ++point) {
            const uint32_t action = point >= 1u && point <= 3u ?
                (uint32_t)expected[point - 1u][w] : 1u;
            REQUIRE((uint32_t)lapisid_svm_launch_lp_decision(&launch_rv,
                    (lapisid_svm_launch_point)point) == action);
        }
        REQUIRE(rv_after((const lapisid_lp_group *)0, LAPISID_STATUS_OK,
                         0) == 0);
    }
    REQUIRE(lapisid_svm_launch_lp_decision(
            (const lapisid_svm_launch_rendezvous *)0,
            LAPISID_SVM_LAUNCH_AT_ABORT) == LAPISID_SVM_LAUNCH_ACT_WAIT);
    for (i = 0; i < RV_INVALID_VARIANTS; ++i) {
        rv_invalid(i, &copy);
        copy.decision = LAPISID_SVM_LAUNCH_WORD(copy.epoch, 0xc3u);
        for (point = 1; point <= 3u; ++point)
            REQUIRE(lapisid_svm_launch_lp_decision(&copy,
                    (lapisid_svm_launch_point)point) ==
                    LAPISID_SVM_LAUNCH_ACT_WAIT);
    }
    return 0;
}

/* The launch fixture: the space of variant 0 with the evidence, both LPs'
 * layouts and control areas (launch_setup) and the permission maps. */
static int rv_fixture(lapisid_svm_capability *capability,
                      lapisid_vmcb_control_layout *layouts,
                      const lapisid_vmcb **vmcbs, lapisid_lp_group *group)
{
    lapisid_svm_capability legacy;
    REQUIRE(launch_space_fixture(0, 1, capability, &legacy) == 0);
    REQUIRE(launch_setup(capability, layouts, vmcbs, group) == 0);
    REQUIRE(lapisid_svm_msrpm_initialize(&launch_msrpm) ==
            LAPISID_STATUS_OK &&
            lapisid_svm_iopm_initialize(&launch_iopm) == LAPISID_STATUS_OK);
    return 0;
}

static void rv_host(uint32_t lp, lapisid_svm_launch_host_view *host)
{
    host->efer = UINT64_C(0x1d01);
    host->cr4 = UINT64_C(0x06a0);
    host->pat = launch_pat;
    host->vm_hsave_pa = UINT64_C(0x08040000) + UINT64_C(0x1000) * lp;
}

/* Writes value at VMCB lp's offset, little-endian, as the processor would. */
static void rv_put(uint32_t lp, uint32_t offset, uint64_t value)
{
    uint32_t i;
    for (i = 0; i < 8u; ++i)
        launch_vmcbs[lp].bytes[offset + i] = (uint8_t)(value >> (8u * i));
}

/* A fresh SVM group of both LPs at the space's root with the LPs in mask
 * marked PREPARED, and a fresh launch_rv in which the LPs in published
 * have published PREPARED. */
static int rv_fresh(lapisid_lp_group *group,
                    const lapisid_vmcb_control_layout *layouts,
                    uint32_t mask, uint32_t published)
{
    uint32_t lp;
    REQUIRE(launch_group(group, LAPISID_BACKEND_SVM, npt_test_space.root_pa,
            mask, layouts) == 0);
    REQUIRE(rv_init(launch_slots, 2, RV_RIP) == 0);
    for (lp = 0; lp < 2u; ++lp) {
        if (((published >> lp) & 1u) != 0u)
            REQUIRE(rv_publish(lp, LAPISID_SVM_LAUNCH_KIND_PREPARED) ==
                    LAPISID_STATUS_OK);
    }
    return 0;
}

/* Both LPs prepared for a probe at rip: each cleared the exit its VMCB
 * may hold from an earlier case, wrote the probe image and published
 * PREPARED, the BSP's wait completed and apply_prepared marked both in a
 * fresh group. */
static int rv_prepare(lapisid_lp_group *group,
                      const lapisid_vmcb_control_layout *layouts, uint64_t rip)
{
    lapisid_svm_launch_progress progress;
    uint32_t lp;
    REQUIRE(launch_group(group, LAPISID_BACKEND_SVM, npt_test_space.root_pa,
            0, layouts) == 0);
    REQUIRE(rv_init(launch_slots, 2, rip) == 0);
    for (lp = 0; lp < 2u; ++lp) {
        rv_put(lp, LAPISID_VMCB_EXITCODE, 0);
        rv_put(lp, LAPISID_VMCB_EXITINTINFO, 0);
        rv_put(lp, LAPISID_VMCB_NRIP, 0);
        REQUIRE(lapisid_svm_launch_probe_write(&launch_rv,
                &launch_vmcbs[lp]) == LAPISID_STATUS_OK);
        REQUIRE(rv_publish(lp, LAPISID_SVM_LAUNCH_KIND_PREPARED) ==
                LAPISID_STATUS_OK);
    }
    REQUIRE(lapisid_svm_launch_wait(&launch_rv,
            LAPISID_SVM_LAUNCH_STAGE_PREPARE, 0, 1, &progress) ==
            LAPISID_STATUS_OK &&
            progress.verdict == LAPISID_SVM_LAUNCH_WAIT_COMPLETE &&
            progress.published_ok == 2);
    REQUIRE(lapisid_svm_launch_apply_prepared(&launch_rv, group) ==
            LAPISID_STATUS_OK);
    return 0;
}

static int rv_apply_is(const lapisid_svm_launch_rendezvous *rv,
                       lapisid_lp_group *group, lapisid_status status,
                       lapisid_status recorded, uint32_t failed_lp)
{
    rv_save(group);
    REQUIRE(lapisid_svm_launch_apply_prepared(rv, group) == status);
    return rv_after(group, recorded, failed_lp);
}

/* The forged group states the BSP-side functions refuse with
 * AUDIT_REQUIRED against no LP: another backend, LP count, no records or
 * policy, a failed phase, or other counts. */
#define RV_GROUP_FORGERIES 7u
static void rv_forge_group(lapisid_lp_group *group, uint32_t forgery)
{
    if (forgery == 0u)
        group->backend = LAPISID_BACKEND_VMX;
    else if (forgery == 1u)
        group->logical_processor_count = 3;
    else if (forgery == 2u)
        group->states = (lapisid_lp_state *)0;
    else if (forgery == 3u)
        group->immutable_policy = (const void *)0;
    else if (forgery == 4u)
        (void)lapisid_lp_group_fail(group, 1, LAPISID_STATUS_UNSUPPORTED);
    else if (forgery == 5u)
        group->prepared_count = 1;
    else
        group->active_count = 1;
}

static int test_svm_launch_apply_prepared(void)
{
    const lapisid_status ok = LAPISID_STATUS_OK;
    const lapisid_status invalid = LAPISID_STATUS_INVALID_ARGUMENT;
    const lapisid_status audit = LAPISID_STATUS_AUDIT_REQUIRED;
    const uint32_t unknown = LAPISID_LP_INDEX_UNKNOWN;
    static const uint32_t refused_words[4] = {0x5a, 0xa5, 0xc3, 0};
    lapisid_svm_capability capability;
    lapisid_vmcb_control_layout layouts[2];
    const lapisid_vmcb *vmcbs[2];
    lapisid_lp_group group;
    lapisid_svm_launch_rendezvous copy;
    lp_cleanup_log log;
    uint32_t i;
    REQUIRE(rv_fixture(&capability, layouts, vmcbs, &group) == 0);
    /* Both LPs reported: both marked with their VMCBs, which the launch
     * check accepts. */
    REQUIRE(rv_fresh(&group, layouts, 0, 3) == 0);
    rv_save(&group);
    REQUIRE(lapisid_svm_launch_apply_prepared(&launch_rv, &group) == ok);
    REQUIRE(group.phase == LAPISID_LP_GROUP_PREPARING &&
            group.prepared_count == 2 && group.active_count == 0 &&
            launch_states[0].phase == LAPISID_LP_PREPARED &&
            launch_states[0].control_page_pa == UINT64_C(0x08020000) &&
            launch_states[1].phase == LAPISID_LP_PREPARED &&
            launch_states[1].control_page_pa == UINT64_C(0x08021000));
    REQUIRE(memcmp(rv_before.slots, launch_slots, sizeof(launch_slots)) == 0 &&
            memcmp(&rv_before.rv, &launch_rv, sizeof(launch_rv)) == 0);
    REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space, layouts,
            vmcbs, 2, &group, ok, 0) == 0);
    /* No group, or an ACTIVE one: nothing written. */
    REQUIRE(rv_fresh(&group, layouts, 0, 3) == 0);
    rv_save(&group);
    REQUIRE(lapisid_svm_launch_apply_prepared(&launch_rv,
            (lapisid_lp_group *)0) == invalid);
    REQUIRE(rv_after(&group, ok, 0) == 0);
    group.phase = LAPISID_LP_GROUP_ACTIVE;
    REQUIRE(rv_apply_is(&launch_rv, &group, audit, ok, 0) == 0);
    /* The rendezvous, the decision and the group state. */
    REQUIRE(rv_fresh(&group, layouts, 0, 3) == 0);
    REQUIRE(rv_apply_is((const lapisid_svm_launch_rendezvous *)0, &group,
            invalid, invalid, unknown) == 0);
    for (i = 0; i < RV_INVALID_VARIANTS; ++i) {
        REQUIRE(rv_fresh(&group, layouts, 0, 3) == 0);
        rv_invalid(i, &copy);
        REQUIRE(rv_apply_is(&copy, &group, invalid, invalid, unknown) == 0);
    }
    for (i = 0; i < 4u; ++i) {
        REQUIRE(rv_fresh(&group, layouts, 0, 3) == 0);
        launch_rv.decision = refused_words[i] == 0 ? 0 :
            rv_word(refused_words[i]);
        REQUIRE(rv_apply_is(&launch_rv, &group, audit, audit, unknown) == 0);
    }
    for (i = 0; i < RV_GROUP_FORGERIES; ++i) {
        REQUIRE(rv_fresh(&group, layouts, 0, 3) == 0);
        rv_forge_group(&group, i);
        REQUIRE(rv_apply_is(&launch_rv, &group, audit, audit, unknown) == 0);
    }
    REQUIRE(rv_fresh(&group, layouts, 1, 3) == 0);
    REQUIRE(rv_apply_is(&launch_rv, &group, audit, audit, unknown) == 0);
    REQUIRE(rv_fresh(&group, layouts, 0, 3) == 0);
    REQUIRE(rv_init(launch_slots, 3, RV_RIP) == 0);
    REQUIRE(rv_apply_is(&launch_rv, &group, audit, audit, unknown) == 0);
    REQUIRE(rv_fresh(&group, layouts, 0, 3) == 0);
    memset(&log, 0, sizeof(log));
    log.fail_index = UINT32_MAX;
    REQUIRE(lapisid_lp_group_rollback(&group, record_lp_cleanup, &log) == ok &&
            log.count == 0 && group.phase == LAPISID_LP_GROUP_ROLLED_BACK);
    REQUIRE(rv_apply_is(&launch_rv, &group, audit, audit, unknown) == 0);
    /* Per LP, in index order: the LPs before the refused one stay
     * PREPARED and are rolled back like any other. */
    REQUIRE(rv_fresh(&group, layouts, 0, 1) == 0);
    REQUIRE(lapisid_svm_launch_apply_prepared(&launch_rv, &group) ==
            LAPISID_STATUS_NOT_INITIALIZED);
    REQUIRE(group.phase == LAPISID_LP_GROUP_ROLLBACK_REQUIRED &&
            group.failed_logical_processor == 1 &&
            group.launch_failure == LAPISID_STATUS_NOT_INITIALIZED &&
            group.prepared_count == 1 &&
            launch_states[0].phase == LAPISID_LP_PREPARED &&
            launch_states[1].phase == LAPISID_LP_EMPTY);
    memset(&log, 0, sizeof(log));
    log.fail_index = UINT32_MAX;
    REQUIRE(lapisid_lp_group_rollback(&group, record_lp_cleanup, &log) == ok &&
            log.count == 1 && log.visited[0] == 0 &&
            group.phase == LAPISID_LP_GROUP_ROLLED_BACK);
    REQUIRE(rv_fresh(&group, layouts, 0, 2) == 0);
    REQUIRE(rv_publish(0, LAPISID_SVM_LAUNCH_KIND_PREPARE_FAILED) == ok);
    REQUIRE(rv_apply_is(&launch_rv, &group, LAPISID_STATUS_UNSUPPORTED,
            LAPISID_STATUS_UNSUPPORTED, 0) == 0);
    REQUIRE(rv_fresh(&group, layouts, 0, 3) == 0);
    launch_slots[0].status = LAPISID_STATUS_INVALID_ARGUMENT;
    rv_seal_both(0, rv_seal(0, 3));
    launch_slots[0].vmcb_pa = 0;
    REQUIRE(rv_apply_is(&launch_rv, &group, invalid, invalid, 0) == 0);
    REQUIRE(rv_fresh(&group, layouts, 0, 1) == 0);
    rv_write(1, LAPISID_SVM_LAUNCH_KIND_ENTERED);
    REQUIRE(lapisid_svm_launch_apply_prepared(&launch_rv, &group) == audit &&
            group.failed_logical_processor == 1 &&
            group.launch_failure == audit &&
            launch_states[0].phase == LAPISID_LP_PREPARED);
    REQUIRE(rv_fresh(&group, layouts, 0, 3) == 0);
    launch_slots[1].seal_tail = rv_seal(1, 1);
    REQUIRE(lapisid_svm_launch_apply_prepared(&launch_rv, &group) ==
            LAPISID_STATUS_NOT_INITIALIZED &&
            group.failed_logical_processor == 1);
    /* lapisid_lp_group_mark_prepared's refusals: one VMCB for both LPs, a
     * VMCB at the translation root. */
    REQUIRE(rv_fresh(&group, layouts, 0, 1) == 0);
    REQUIRE(lapisid_svm_launch_publish(&launch_rv, 1,
            LAPISID_SVM_LAUNCH_KIND_PREPARED, ok, UINT64_C(0x08020000),
            (const lapisid_svm_launch_exit *)0) == ok);
    REQUIRE(lapisid_svm_launch_apply_prepared(&launch_rv, &group) == invalid &&
            group.failed_logical_processor == 1 &&
            group.launch_failure == invalid &&
            launch_states[0].phase == LAPISID_LP_PREPARED &&
            launch_states[1].phase == LAPISID_LP_EMPTY);
    REQUIRE(rv_fresh(&group, layouts, 0, 2) == 0);
    REQUIRE(lapisid_svm_launch_publish(&launch_rv, 0,
            LAPISID_SVM_LAUNCH_KIND_PREPARED, ok, npt_test_space.root_pa,
            (const lapisid_svm_launch_exit *)0) == ok);
    REQUIRE(rv_apply_is(&launch_rv, &group, invalid, invalid, 0) == 0);
    return 0;
}

/* The probe image's 29 nonzero bytes for RIP 7000h, by VMCB offset. */
static const uint16_t rv_image_offsets[29] = {
    0x410, 0x412, 0x413, 0x414, 0x415, 0x416, 0x417, 0x420, 0x422, 0x423,
    0x424, 0x425, 0x426, 0x427, 0x4d1, 0x558, 0x561, 0x568, 0x569, 0x56a,
    0x56b, 0x570, 0x579, 0x668, 0x669, 0x66a, 0x66c, 0x66d, 0x66e
};
static const uint8_t rv_image_values[29] = {
    0x08, 0x9b, 0x0c, 0xff, 0xff, 0xff, 0xff, 0x10, 0x93, 0x0c,
    0xff, 0xff, 0xff, 0xff, 0x10, 0x11, 0x04, 0xf0, 0x0f, 0xff,
    0xff, 0x02, 0x70, 0x06, 0x04, 0x07, 0x06, 0x04, 0x07
};

/* VMCB lp's state-save area is the probe image for RIP 7000h. */
static int rv_image_is(uint32_t lp)
{
    uint32_t offset;
    uint32_t j = 0;
    for (offset = 0x400; offset < 0x1000; ++offset) {
        uint8_t expected = 0;
        if (j < 29u && rv_image_offsets[j] == offset)
            expected = rv_image_values[j++];
        REQUIRE(launch_vmcbs[lp].bytes[offset] == expected);
    }
    REQUIRE(j == 29u);
    return 0;
}

static int rv_probe_write_is(const lapisid_svm_launch_rendezvous *rv,
                             lapisid_vmcb *vmcb, lapisid_status status)
{
    rv_save((const lapisid_lp_group *)0);
    REQUIRE(lapisid_svm_launch_probe_write(rv, vmcb) == status);
    return rv_after((const lapisid_lp_group *)0, LAPISID_STATUS_OK, 0);
}

static int test_svm_launch_probe_write(void)
{
    static const uint32_t refused_words[4] = {0x5a, 0xa5, 0xc3, 0};
    static uint8_t control[0x400];
    static lapisid_vmcb junk;
    lapisid_svm_capability capability;
    lapisid_vmcb_control_layout layouts[2];
    const lapisid_vmcb *vmcbs[2];
    lapisid_lp_group group;
    lapisid_svm_launch_rendezvous copy;
    lapisid_svm_launch_rendezvous *inner;
    uint32_t lp;
    uint32_t i;
    REQUIRE(rv_fixture(&capability, layouts, vmcbs, &group) == 0);
    REQUIRE(rv_init(launch_slots, 2, RV_RIP) == 0);
    for (lp = 0; lp < 2u; ++lp) {
        memset(&launch_vmcbs[lp].bytes[0x400], RV_SENTINEL, 0xc00);
        memcpy(control, launch_vmcbs[lp].bytes, sizeof(control));
        REQUIRE(lapisid_svm_launch_probe_write(&launch_rv,
                &launch_vmcbs[lp]) == LAPISID_STATUS_OK);
        REQUIRE(memcmp(control, launch_vmcbs[lp].bytes, sizeof(control)) == 0);
        REQUIRE(rv_image_is(lp) == 0);
        REQUIRE(lapisid_vmcb_check_control(&capability, &layouts[lp],
                &launch_vmcbs[lp]) == LAPISID_STATUS_OK);
    }
    REQUIRE(sources_bytes_are(launch_probe_page, sizeof(launch_probe_page),
                              RV_PROBE_FILL));
    /* The control area is not the probe's to write: a page whose control
     * area is all 5Ah keeps every byte of it, 3FFh included, and gets the
     * same image. */
    memset(&junk, 0x5a, sizeof(junk));
    REQUIRE(lapisid_svm_launch_probe_write(&launch_rv, &junk) ==
            LAPISID_STATUS_OK);
    REQUIRE(sources_bytes_are(junk.bytes, 0x400, 0x5a));
    REQUIRE(memcmp(&junk.bytes[0x400], &launch_vmcbs[0].bytes[0x400],
                   0xc00) == 0);
    REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space, layouts,
            vmcbs, 2, &group, LAPISID_STATUS_OK, 0) == 0);
    /* The RIP follows the rendezvous. */
    REQUIRE(rv_init(launch_slots, 2, UINT64_C(0xfffffffc)) == 0);
    REQUIRE(lapisid_svm_launch_probe_write(&launch_rv, &launch_vmcbs[1]) ==
            LAPISID_STATUS_OK);
    REQUIRE(launch_vmcbs[1].bytes[0x578] == 0xfc &&
            launch_vmcbs[1].bytes[0x579] == 0xff &&
            launch_vmcbs[1].bytes[0x57a] == 0xff &&
            launch_vmcbs[1].bytes[0x57b] == 0xff &&
            launch_vmcbs[1].bytes[0x57c] == 0 &&
            launch_vmcbs[1].bytes[0x577] == 0);
    REQUIRE(rv_init(launch_slots, 2, RV_RIP) == 0);
    REQUIRE(lapisid_svm_launch_probe_write(&launch_rv, &launch_vmcbs[1]) ==
            LAPISID_STATUS_OK && rv_image_is(1) == 0);
    /* Refusals write nothing. */
    REQUIRE(rv_probe_write_is((const lapisid_svm_launch_rendezvous *)0,
            &launch_vmcbs[0], LAPISID_STATUS_INVALID_ARGUMENT) == 0);
    REQUIRE(rv_probe_write_is(&launch_rv, (lapisid_vmcb *)0,
            LAPISID_STATUS_INVALID_ARGUMENT) == 0);
    for (i = 0; i < RV_INVALID_VARIANTS; ++i) {
        rv_invalid(i, &copy);
        REQUIRE(rv_probe_write_is(&copy, &launch_vmcbs[0],
                LAPISID_STATUS_INVALID_ARGUMENT) == 0);
    }
    for (i = 0; i < 4u; ++i) {
        launch_rv.decision = refused_words[i] == 0 ? 0 :
            rv_word(refused_words[i]);
        REQUIRE(rv_probe_write_is(&launch_rv, &launch_vmcbs[0],
                LAPISID_STATUS_AUDIT_REQUIRED) == 0);
    }
    launch_rv.decision = rv_word(0x3c);
    /* The VMCB page against *rv, the slots and the probe bytes. */
    inner = (lapisid_svm_launch_rendezvous *)(void *)
        &launch_vmcbs[1].bytes[0x800];
    memcpy(inner, &launch_rv, sizeof(*inner));
    REQUIRE(rv_probe_write_is(inner, &launch_vmcbs[1],
            LAPISID_STATUS_INVALID_ARGUMENT) == 0);
    memcpy(&copy, &launch_rv, sizeof(copy));
    copy.slots = (lapisid_svm_launch_slot *)(void *)
        &launch_vmcbs[1].bytes[0xf80];
    REQUIRE(rv_probe_write_is(&copy, &launch_vmcbs[1],
            LAPISID_STATUS_INVALID_ARGUMENT) == 0);
    copy.slots = launch_slots;
    copy.probe_code = &launch_vmcbs[1].bytes[0xffd];
    REQUIRE(rv_probe_write_is(&copy, &launch_vmcbs[1],
            LAPISID_STATUS_INVALID_ARGUMENT) == 0);
    copy.probe_code = &launch_vmcbs[0].bytes[0xffe];
    REQUIRE(rv_probe_write_is(&copy, &launch_vmcbs[1],
            LAPISID_STATUS_INVALID_ARGUMENT) == 0);
    copy.probe_code = &launch_vmcbs[0].bytes[0xffd];
    REQUIRE(lapisid_svm_launch_probe_write(&copy, &launch_vmcbs[1]) ==
            LAPISID_STATUS_OK && rv_image_is(1) == 0);
    /* A rendezvous or a slot array just before the VMCB page: eight bytes
     * of overlap (64 for the slot array, one slot) are refused, adjacency
     * is accepted. */
    inner = (lapisid_svm_launch_rendezvous *)(void *)
        &launch_vmcbs[0].bytes[0xfd8];
    memcpy(inner, &launch_rv, sizeof(*inner));
    REQUIRE(rv_probe_write_is(inner, &launch_vmcbs[1],
            LAPISID_STATUS_INVALID_ARGUMENT) == 0);
    inner = (lapisid_svm_launch_rendezvous *)(void *)
        &launch_vmcbs[0].bytes[0xfd0];
    memcpy(inner, &launch_rv, sizeof(*inner));
    REQUIRE(lapisid_svm_launch_probe_write(inner, &launch_vmcbs[1]) ==
            LAPISID_STATUS_OK && rv_image_is(1) == 0);
    memcpy(&copy, &launch_rv, sizeof(copy));
    copy.slots = (lapisid_svm_launch_slot *)(void *)
        &launch_vmcbs[0].bytes[0xfc0];
    REQUIRE(rv_probe_write_is(&copy, &launch_vmcbs[1],
            LAPISID_STATUS_INVALID_ARGUMENT) == 0);
    copy.slots = (lapisid_svm_launch_slot *)(void *)
        &launch_vmcbs[0].bytes[0xf80];
    REQUIRE(lapisid_svm_launch_probe_write(&copy, &launch_vmcbs[1]) ==
            LAPISID_STATUS_OK && rv_image_is(1) == 0);
    /* The same at the page's end: a rendezvous over its last eight bytes,
     * a slot array over its last slot, the probe bytes from its last byte
     * on. VMCB 1's first bytes, under the rendezvous, are restored. */
    memcpy(control, launch_vmcbs[1].bytes, sizeof(*inner));
    inner = (lapisid_svm_launch_rendezvous *)(void *)
        &launch_vmcbs[0].bytes[0xff8];
    memcpy(inner, &launch_rv, sizeof(*inner));
    REQUIRE(rv_probe_write_is(inner, &launch_vmcbs[0],
            LAPISID_STATUS_INVALID_ARGUMENT) == 0);
    memcpy(launch_vmcbs[1].bytes, control, sizeof(*inner));
    memcpy(&copy, &launch_rv, sizeof(copy));
    copy.slots = (lapisid_svm_launch_slot *)(void *)
        &launch_vmcbs[0].bytes[0xfc0];
    REQUIRE(rv_probe_write_is(&copy, &launch_vmcbs[0],
            LAPISID_STATUS_INVALID_ARGUMENT) == 0);
    copy.slots = launch_slots;
    copy.probe_code = &launch_vmcbs[0].bytes[0xfff];
    REQUIRE(rv_probe_write_is(&copy, &launch_vmcbs[0],
            LAPISID_STATUS_INVALID_ARGUMENT) == 0);
    memcpy(&copy, &launch_rv, sizeof(copy));
    copy.probe_code = &launch_vmcbs[1].bytes[0];
    REQUIRE(lapisid_svm_launch_probe_write(&copy, &launch_vmcbs[0]) ==
            LAPISID_STATUS_OK && rv_image_is(0) == 0);
    return 0;
}

static int rv_release_is(lapisid_svm_launch_rendezvous *rv,
                         lapisid_lp_group *group,
                         const lapisid_npt_space *space,
                         lapisid_status status, lapisid_status recorded,
                         uint32_t failed_lp)
{
    rv_save(group);
    REQUIRE(lapisid_svm_launch_release(rv, group, space, &launch_msrpm,
            &launch_iopm) == status);
    return rv_after(group, recorded, failed_lp);
}

/* The 4-KByte leaf entry that maps gpa in the launch space, walked from
 * its root (pool[0]) through present non-leaf entries; NULL otherwise. */
static uint64_t *rv_npt_leaf(uint64_t gpa)
{
    lapisid_translation_table *table = npt_test_space.pool[0].table;
    uint32_t level;
    for (level = 4; level > 1u; --level) {
        const uint64_t entry =
            table->entries[(gpa >> (12u + 9u * (level - 1u))) & 0x1ffu];
        const uint64_t next = entry & UINT64_C(0x000ffffffffff000);
        uint32_t i;
        if ((entry & UINT64_C(0x81)) != UINT64_C(0x01))
            return (uint64_t *)0;
        table = (lapisid_translation_table *)0;
        for (i = 0; i < npt_test_space.table_count; ++i) {
            if (npt_test_space.pool[i].physical_address == next)
                table = npt_test_space.pool[i].table;
        }
        if (table == (lapisid_translation_table *)0)
            return (uint64_t *)0;
    }
    return &table->entries[(gpa >> 12) & 0x1ffu];
}

static int test_svm_launch_release(void)
{
    const lapisid_status ok = LAPISID_STATUS_OK;
    const lapisid_status invalid = LAPISID_STATUS_INVALID_ARGUMENT;
    const lapisid_status audit = LAPISID_STATUS_AUDIT_REQUIRED;
    const uint32_t unknown = LAPISID_LP_INDEX_UNKNOWN;
    static const uint64_t refused_rips[3] = {
        UINT64_C(0x9f000), UINT64_C(0x08000000), UINT64_C(0xd0000000)
    };
    static const uint64_t accepted_rips[2] = {
        UINT64_C(0x1000), UINT64_C(0x9effd)
    };
    static const uint32_t refused_words[4] = {0x5a, 0xa5, 0xc3, 0};
    lapisid_svm_capability capability;
    lapisid_vmcb_control_layout layouts[2];
    const lapisid_vmcb *vmcbs[2];
    lapisid_lp_group group;
    lapisid_svm_launch_rendezvous copy;
    lapisid_npt_space space;
    uint64_t *leaf;
    uint64_t saved;
    uint8_t map_byte;
    uint32_t i;
    REQUIRE(rv_fixture(&capability, layouts, vmcbs, &group) == 0);
    REQUIRE(rv_prepare(&group, layouts, RV_RIP) == 0);
    REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space, layouts,
            vmcbs, 2, &group, ok, 0) == 0);
    /* The probe bytes, then RELEASE, and nothing else. */
    rv_save(&group);
    REQUIRE(lapisid_svm_launch_release(&launch_rv, &group, &npt_test_space,
            &launch_msrpm, &launch_iopm) == ok);
    REQUIRE(launch_probe_page[0] == 0x0f && launch_probe_page[1] == 0x01 &&
            launch_probe_page[2] == 0xd9 &&
            launch_rv.decision == UINT64_C(0x010203040000005a));
    rv_before.probe[0] = 0x0f;
    rv_before.probe[1] = 0x01;
    rv_before.probe[2] = 0xd9;
    rv_before.rv.decision = UINT64_C(0x010203040000005a);
    REQUIRE(rv_after(&group, ok, 0) == 0);
    /* A second release. */
    REQUIRE(rv_release_is(&launch_rv, &group, &npt_test_space, audit, audit,
            unknown) == 0);
    /* No group, or an ACTIVE one: nothing written. */
    REQUIRE(rv_prepare(&group, layouts, RV_RIP) == 0);
    rv_save(&group);
    REQUIRE(lapisid_svm_launch_release(&launch_rv, (lapisid_lp_group *)0,
            &npt_test_space, &launch_msrpm, &launch_iopm) == invalid);
    REQUIRE(rv_after(&group, ok, 0) == 0);
    group.phase = LAPISID_LP_GROUP_ACTIVE;
    REQUIRE(rv_release_is(&launch_rv, &group, &npt_test_space, audit, ok,
            0) == 0);
    /* The arguments, the decision and the group state. */
    REQUIRE(rv_prepare(&group, layouts, RV_RIP) == 0);
    REQUIRE(rv_release_is((lapisid_svm_launch_rendezvous *)0, &group,
            &npt_test_space, invalid, invalid, unknown) == 0);
    for (i = 0; i < RV_INVALID_VARIANTS; ++i) {
        REQUIRE(rv_prepare(&group, layouts, RV_RIP) == 0);
        rv_invalid(i, &copy);
        REQUIRE(rv_release_is(&copy, &group, &npt_test_space, invalid, invalid,
                unknown) == 0);
    }
    for (i = 0; i < 3u; ++i) {
        /* Refused before the decision, which is RELEASE here. */
        REQUIRE(rv_prepare(&group, layouts, RV_RIP) == 0);
        launch_rv.decision = rv_word(0x5a);
        rv_save(&group);
        REQUIRE(lapisid_svm_launch_release(&launch_rv, &group,
                i == 0u ? (const lapisid_npt_space *)0 : &npt_test_space,
                i == 1u ? (const lapisid_svm_msrpm *)0 : &launch_msrpm,
                i == 2u ? (const lapisid_svm_iopm *)0 : &launch_iopm) ==
                invalid);
        REQUIRE(rv_after(&group, invalid, unknown) == 0);
    }
    for (i = 0; i < 4u; ++i) {
        REQUIRE(rv_prepare(&group, layouts, RV_RIP) == 0);
        launch_rv.decision = refused_words[i] == 0 ? 0 :
            rv_word(refused_words[i]);
        REQUIRE(rv_release_is(&launch_rv, &group, &npt_test_space, audit,
                audit, unknown) == 0);
    }
    for (i = 0; i < RV_GROUP_FORGERIES; ++i) {
        REQUIRE(rv_prepare(&group, layouts, RV_RIP) == 0);
        rv_forge_group(&group, i);
        REQUIRE(rv_release_is(&launch_rv, &group, &npt_test_space, audit,
                audit, unknown) == 0);
    }
    /* Per LP: the slot, then the record. */
    REQUIRE(rv_prepare(&group, layouts, RV_RIP) == 0);
    launch_slots[1].seal_tail = rv_seal(1, 1);
    REQUIRE(rv_release_is(&launch_rv, &group, &npt_test_space,
            LAPISID_STATUS_NOT_INITIALIZED, LAPISID_STATUS_NOT_INITIALIZED,
            1) == 0);
    REQUIRE(rv_prepare(&group, layouts, RV_RIP) == 0);
    rv_write(1, LAPISID_SVM_LAUNCH_KIND_PREPARE_FAILED);
    launch_slots[1].status = LAPISID_STATUS_INVALID_ARGUMENT;
    REQUIRE(rv_release_is(&launch_rv, &group, &npt_test_space, invalid,
            invalid, 1) == 0);
    REQUIRE(rv_prepare(&group, layouts, RV_RIP) == 0);
    rv_write(0, LAPISID_SVM_LAUNCH_KIND_ENTERED);
    rv_write(1, LAPISID_SVM_LAUNCH_KIND_EMPTY);
    REQUIRE(rv_release_is(&launch_rv, &group, &npt_test_space, audit, audit,
            0) == 0);
    REQUIRE(rv_prepare(&group, layouts, RV_RIP) == 0);
    launch_states[1].control_page_pa = UINT64_C(0x08022000);
    REQUIRE(rv_release_is(&launch_rv, &group, &npt_test_space, audit, audit,
            1) == 0);
    REQUIRE(rv_prepare(&group, layouts, RV_RIP) == 0);
    launch_states[1].phase = LAPISID_LP_ACTIVE;
    REQUIRE(rv_release_is(&launch_rv, &group, &npt_test_space, audit, audit,
            1) == 0);
    /* The space's root, the maps, the probe page. */
    REQUIRE(rv_prepare(&group, layouts, RV_RIP) == 0);
    memcpy(&space, &npt_test_space, sizeof(space));
    space.root_pa += UINT64_C(0x1000);
    REQUIRE(rv_release_is(&launch_rv, &group, &space, audit, audit,
            unknown) == 0);
    REQUIRE(rv_prepare(&group, layouts, RV_RIP) == 0);
    map_byte = launch_msrpm.bytes[0];
    launch_msrpm.bytes[0] = (uint8_t)(map_byte ^ 1u);
    REQUIRE(rv_release_is(&launch_rv, &group, &npt_test_space, audit, audit,
            unknown) == 0);
    launch_msrpm.bytes[0] = map_byte;
    REQUIRE(rv_prepare(&group, layouts, RV_RIP) == 0);
    map_byte = launch_iopm.bytes[0x100];
    launch_iopm.bytes[0x100] = (uint8_t)(map_byte ^ 0x80u);
    REQUIRE(rv_release_is(&launch_rv, &group, &npt_test_space, audit, audit,
            unknown) == 0);
    launch_iopm.bytes[0x100] = map_byte;
    for (i = 0; i < 3u; ++i) {
        REQUIRE(rv_prepare(&group, layouts, refused_rips[i]) == 0);
        REQUIRE(rv_release_is(&launch_rv, &group, &npt_test_space, audit,
                audit, unknown) == 0);
    }
    REQUIRE(rv_prepare(&group, layouts, RV_RIP) == 0);
    memcpy(&space, &npt_test_space, sizeof(space));
    space.built = 0;
    REQUIRE(rv_release_is(&launch_rv, &group, &space, invalid, invalid,
            unknown) == 0);
    REQUIRE(rv_prepare(&group, layouts, RV_RIP) == 0);
    leaf = rv_npt_leaf(RV_RIP);
    REQUIRE(leaf != (uint64_t *)0 &&
            (*leaf & UINT64_C(0x000ffffffffff000)) == RV_RIP);
    saved = *leaf;
    *leaf = (saved & ~UINT64_C(0x000ffffffffff000)) | UINT64_C(0x8000);
    REQUIRE(rv_release_is(&launch_rv, &group, &npt_test_space, audit, audit,
            unknown) == 0);
    *leaf = saved;
    for (i = 0; i < 2u; ++i) {
        REQUIRE(rv_prepare(&group, layouts, accepted_rips[i]) == 0);
        REQUIRE(lapisid_svm_launch_release(&launch_rv, &group, &npt_test_space,
                &launch_msrpm, &launch_iopm) == ok);
        REQUIRE(launch_rv.probe_code[0] == 0x0f &&
                launch_rv.probe_code[1] == 0x01 &&
                launch_rv.probe_code[2] == 0xd9);
    }
    REQUIRE(lapisid_npt_space_audit(&npt_test_space) == ok);
    return 0;
}

/* LP lp's entry: it proceeds at AT_RELEASE and passes check_entry; the
 * test plays the processor, whose #VMEXIT writes EXITCODE exit_code and
 * nRIP 7003h, RIP staying at the instruction; check_exit judges the exit
 * and the LP publishes ENTERED, or ENTRY_FAILED with check_exit's status. */
static int rv_enter(uint32_t lp, const lapisid_svm_capability *capability,
                    const lapisid_vmcb_control_layout *layouts,
                    uint64_t exit_code)
{
    lapisid_svm_launch_host_view host;
    lapisid_svm_launch_exit exit;
    lapisid_status status;
    rv_host(lp, &host);
    REQUIRE(lapisid_svm_launch_lp_decision(&launch_rv,
            LAPISID_SVM_LAUNCH_AT_RELEASE) == LAPISID_SVM_LAUNCH_ACT_PROCEED);
    REQUIRE(lapisid_svm_launch_check_entry(&launch_rv, lp, capability,
            &layouts[lp], &npt_test_space, &launch_vmcbs[lp], &host) ==
            LAPISID_STATUS_OK);
    rv_put(lp, LAPISID_VMCB_EXITCODE, exit_code);
    rv_put(lp, LAPISID_VMCB_NRIP, RV_RIP + 3u);
    status = lapisid_svm_launch_check_exit(&launch_rv, &launch_vmcbs[lp],
                                           &exit);
    REQUIRE(status == (exit_code == UINT64_C(0x81) ? LAPISID_STATUS_OK :
                       LAPISID_STATUS_AUDIT_REQUIRED));
    REQUIRE(lapisid_svm_launch_publish(&launch_rv, lp,
            status == LAPISID_STATUS_OK ? LAPISID_SVM_LAUNCH_KIND_ENTERED :
            LAPISID_SVM_LAUNCH_KIND_ENTRY_FAILED, status, layouts[lp].vmcb_pa,
            &exit) == LAPISID_STATUS_OK);
    return 0;
}

/* check_entry for LP lp returns status and writes nothing. */
static int rv_entry_is(uint32_t lp, const lapisid_svm_capability *capability,
                       const lapisid_vmcb_control_layout *layout,
                       const lapisid_npt_space *space,
                       const lapisid_svm_launch_host_view *host,
                       lapisid_status status)
{
    rv_save((const lapisid_lp_group *)0);
    REQUIRE(lapisid_svm_launch_check_entry(&launch_rv, lp, capability, layout,
            space, &launch_vmcbs[lp], host) == status);
    return rv_after((const lapisid_lp_group *)0, LAPISID_STATUS_OK, 0);
}

/* check_entry for LP 0 refuses with AUDIT_REQUIRED once VMCB 0's byte at
 * offset is value, and passes again once it is restored. */
static int rv_entry_byte_refused(const lapisid_svm_capability *capability,
                                 const lapisid_vmcb_control_layout *layouts,
                                 const lapisid_svm_launch_host_view *host,
                                 uint32_t offset, uint8_t value)
{
    const uint8_t saved = launch_vmcbs[0].bytes[offset];
    launch_vmcbs[0].bytes[offset] = value;
    REQUIRE(rv_entry_is(0, capability, &layouts[0], &npt_test_space, host,
            LAPISID_STATUS_AUDIT_REQUIRED) == 0);
    launch_vmcbs[0].bytes[offset] = saved;
    return rv_entry_is(0, capability, &layouts[0], &npt_test_space, host,
                       LAPISID_STATUS_OK);
}

/* With SME the space's effective width is 43, the reported 48 less the
 * fixture's reduction of 5. A host save area with a bit at or above it,
 * the mapped probe page's address with bit 43, 44 or 47 set (where some
 * parts put the C-bit), is refused; the page just below 2^43, which the
 * space does not map, is accepted. */
static int rv_entry_sme(void)
{
    static const uint32_t bits[3] = {43, 44, 47};
    lapisid_svm_capability capability;
    lapisid_svm_capability legacy;
    lapisid_vmcb_control_layout layouts[2];
    const lapisid_vmcb *vmcbs[2];
    lapisid_lp_group group;
    lapisid_svm_launch_host_view host;
    uint32_t i;
    REQUIRE(launch_evidence_fixture(1, 1, &capability, &legacy) == 0);
    REQUIRE(launch_space_build(0, &capability) == 0);
    REQUIRE(capability.effective_physical_address_bits == 43u &&
            npt_test_space.effective_physical_address_bits == 43u);
    REQUIRE(launch_setup(&capability, layouts, vmcbs, &group) == 0);
    REQUIRE(lapisid_svm_msrpm_initialize(&launch_msrpm) ==
            LAPISID_STATUS_OK &&
            lapisid_svm_iopm_initialize(&launch_iopm) == LAPISID_STATUS_OK);
    REQUIRE(rv_prepare(&group, layouts, RV_RIP) == 0);
    REQUIRE(lapisid_svm_launch_release(&launch_rv, &group, &npt_test_space,
            &launch_msrpm, &launch_iopm) == LAPISID_STATUS_OK);
    rv_host(0, &host);
    REQUIRE(rv_entry_is(0, &capability, &layouts[0], &npt_test_space, &host,
            LAPISID_STATUS_OK) == 0);
    for (i = 0; i < 3u; ++i) {
        host.vm_hsave_pa = RV_RIP | (UINT64_C(1) << bits[i]);
        REQUIRE(rv_entry_is(0, &capability, &layouts[0], &npt_test_space,
                &host, LAPISID_STATUS_AUDIT_REQUIRED) == 0);
    }
    host.vm_hsave_pa = (UINT64_C(1) << 43) - UINT64_C(0x1000);
    REQUIRE(rv_entry_is(0, &capability, &layouts[0], &npt_test_space, &host,
            LAPISID_STATUS_OK) == 0);
    return 0;
}

static int test_svm_launch_check_entry(void)
{
    const lapisid_status ok = LAPISID_STATUS_OK;
    const lapisid_status invalid = LAPISID_STATUS_INVALID_ARGUMENT;
    const lapisid_status audit = LAPISID_STATUS_AUDIT_REQUIRED;
    static const uint32_t refused_words[3] = {0x3c, 0xc3, 0xa5};
    static const uint32_t exit_bytes[8] = {
        0x068, 0x070, 0x078, 0x080, 0x088, 0x08f, 0x0c8, 0x0df
    };
    static const uint16_t image_offsets[11] = {
        0x400, 0x412, 0x420, 0x4d1, 0x558, 0x560, 0x568, 0x571, 0x578,
        0x668, 0xfff
    };
    static const uint8_t image_values[11] = {
        0x01, 0x9a, 0x18, 0x11, 0x31, 0x01, 0xf1, 0x02, 0x01, 0x07, 0x01
    };
    static const uint8_t refused_probes[4][3] = {
        {0x0f, 0x01, 0xd8}, {0x0f, 0x01, 0xda}, {0x0e, 0x01, 0xd9},
        {0x0f, 0x00, 0xd9}
    };
    static const uint64_t refused_eventinj[3] = {
        LAPISID_SVM_EVENTINJ_DB, LAPISID_SVM_EVENTINJ_GP0,
        UINT64_C(0x000000008000030e)
    };
    lapisid_svm_capability capability;
    lapisid_svm_capability flush_all;
    lapisid_vmcb_control_layout layouts[2];
    lapisid_vmcb_control_layout layout;
    const lapisid_vmcb *vmcbs[2];
    lapisid_lp_group group;
    lapisid_svm_launch_rendezvous copy;
    lapisid_svm_launch_host_view host;
    lapisid_svm_launch_host_view other;
    lapisid_npt_space space;
    uint32_t i;
    REQUIRE(rv_fixture(&capability, layouts, vmcbs, &group) == 0);
    REQUIRE(rv_prepare(&group, layouts, RV_RIP) == 0);
    REQUIRE(lapisid_svm_launch_release(&launch_rv, &group, &npt_test_space,
            &launch_msrpm, &launch_iopm) == ok);
    rv_host(1, &host);
    REQUIRE(rv_entry_is(1, &capability, &layouts[1], &npt_test_space, &host,
            ok) == 0);
    rv_host(0, &host);
    REQUIRE(rv_entry_is(0, &capability, &layouts[0], &npt_test_space, &host,
            ok) == 0);
    /* The decision and the LP's own slot. */
    for (i = 0; i < 3u; ++i) {
        launch_rv.decision = rv_word(refused_words[i]);
        REQUIRE(rv_entry_is(0, &capability, &layouts[0], &npt_test_space,
                &host, audit) == 0);
    }
    launch_rv.decision = rv_word(0x5a);
    for (i = 0; i < 4u; ++i) {
        if (i == 0u)
            rv_write(0, LAPISID_SVM_LAUNCH_KIND_ENTERED);
        else if (i == 1u)
            rv_write(0, LAPISID_SVM_LAUNCH_KIND_EMPTY);
        else if (i == 2u)
            launch_slots[0].seal_tail = rv_seal(0, 4);
        else
            launch_slots[0].reserved = 1;
        REQUIRE(rv_entry_is(0, &capability, &layouts[0], &npt_test_space,
                &host, audit) == 0);
        rv_write(0, LAPISID_SVM_LAUNCH_KIND_PREPARED);
    }
    memcpy(&layout, &layouts[0], sizeof(layout));
    layout.vmcb_pa = layouts[1].vmcb_pa;
    REQUIRE(rv_entry_is(0, &capability, &layout, &npt_test_space, &host,
            audit) == 0);
    /* A torn slot, whose view has VMCB 0, against a layout with VMCB 0:
     * refused at the slot's kind. */
    launch_slots[0].seal_tail = rv_seal(0, 4);
    layout.vmcb_pa = 0;
    REQUIRE(rv_entry_is(0, &capability, &layout, &npt_test_space, &host,
            audit) == 0);
    rv_write(0, LAPISID_SVM_LAUNCH_KIND_PREPARED);
    /* The host's state. */
    for (i = 0; i < 9u; ++i) {
        memcpy(&other, &host, sizeof(other));
        if (i == 0u)
            other.efer = UINT64_C(0x0d01);
        else if (i == 1u)
            other.efer = UINT64_C(0x1501);
        else if (i == 2u)
            other.cr4 = UINT64_C(0x16a0);
        else if (i == 3u)
            other.pat = launch_pat ^ UINT64_C(0x01);
        else if (i == 4u)
            other.pat = launch_pat ^ (UINT64_C(0x01) << 56);
        else if (i == 5u)
            other.vm_hsave_pa = 0;
        else if (i == 6u)
            other.vm_hsave_pa = UINT64_C(0x08040800);
        else if (i == 7u)
            other.vm_hsave_pa = UINT64_C(0x08040001);
        else
            other.vm_hsave_pa = RV_RIP;
        REQUIRE(rv_entry_is(0, &capability, &layouts[0], &npt_test_space,
                &other, audit) == 0);
    }
    memcpy(&other, &host, sizeof(other));
    other.vm_hsave_pa = UINT64_C(0x0001000000000000);
    REQUIRE(rv_entry_is(0, &capability, &layouts[0], &npt_test_space, &other,
            invalid) == 0);
    other.vm_hsave_pa = UINT64_C(0x00000000d0000000);
    REQUIRE(rv_entry_is(0, &capability, &layouts[0], &npt_test_space, &other,
            audit) == 0);
    other.vm_hsave_pa = UINT64_C(0x0000000440000000);
    REQUIRE(rv_entry_is(0, &capability, &layouts[0], &npt_test_space, &other,
            ok) == 0);
    memcpy(&space, &npt_test_space, sizeof(space));
    space.root_pa += UINT64_C(0x1000);
    REQUIRE(rv_entry_is(0, &capability, &layouts[0], &space, &host,
            audit) == 0);
    memcpy(&space, &npt_test_space, sizeof(space));
    space.built = 0;
    REQUIRE(rv_entry_is(0, &capability, &layouts[0], &space, &host,
            invalid) == 0);
    /* A host save area at 0 is refused before the lookup. The case uses
     * the unbuilt space, whose lookup would return INVALID_ARGUMENT: in
     * the fixture's space page 0 is mapped, and the lookup's OK would give
     * AUDIT_REQUIRED too, which would not tell the rule apart. */
    memcpy(&other, &host, sizeof(other));
    other.vm_hsave_pa = 0;
    REQUIRE(rv_entry_is(0, &capability, &layouts[0], &space, &other,
            audit) == 0);
    /* VMRUN's host-state write never lands on LapisID's own pages, none of
     * which the space maps: N_CR3 and the rest of the pool (tables in use,
     * then spare pages), this LP's VMCB page, MSRPM and IOPM. The page
     * after each is accepted: for the VMCB LP 1's, as the page after LP
     * 0's VMCB is LP 1's VMCB. */
    REQUIRE(npt_test_space.table_count == LAUNCH_TEST_TABLES &&
            npt_test_space.pool_capacity == LAUNCH_TEST_POOL &&
            npt_test_space.pool[0].physical_address ==
                npt_test_space.root_pa &&
            npt_test_space.pool[LAUNCH_TEST_POOL - 1u].physical_address ==
                UINT64_C(0x0801b000));
    for (i = 0; i < 11u; ++i) {
        memcpy(&other, &host, sizeof(other));
        if (i == 0u)
            other.vm_hsave_pa = npt_test_space.root_pa;
        else if (i == 1u)
            other.vm_hsave_pa = npt_test_space.pool[1].physical_address;
        else if (i == 2u)
            other.vm_hsave_pa = npt_test_space.pool[
                LAUNCH_TEST_TABLES - 1u].physical_address;
        else if (i == 3u)
            other.vm_hsave_pa = npt_test_space.pool[
                LAUNCH_TEST_TABLES].physical_address;
        else if (i == 4u)
            other.vm_hsave_pa = npt_test_space.pool[
                LAUNCH_TEST_POOL - 1u].physical_address;
        else if (i == 5u)
            other.vm_hsave_pa = layouts[0].vmcb_pa;
        else if (i == 6u)
            other.vm_hsave_pa = layouts[0].msrpm_pa;
        else if (i == 7u)
            other.vm_hsave_pa = layouts[0].msrpm_pa + UINT64_C(0x1000);
        else if (i == 8u)
            other.vm_hsave_pa = layouts[0].iopm_pa;
        else if (i == 9u)
            other.vm_hsave_pa = layouts[0].iopm_pa + UINT64_C(0x1000);
        else
            other.vm_hsave_pa = layouts[0].iopm_pa + UINT64_C(0x2000);
        REQUIRE(rv_entry_is(0, &capability, &layouts[0], &npt_test_space,
                &other, audit) == 0);
    }
    memcpy(&other, &host, sizeof(other));
    other.vm_hsave_pa = UINT64_C(0x0801c000);
    REQUIRE(rv_entry_is(0, &capability, &layouts[0], &npt_test_space, &other,
            ok) == 0);
    other.vm_hsave_pa = layouts[0].iopm_pa + LAPISID_SVM_IOPM_SIZE;
    REQUIRE(rv_entry_is(0, &capability, &layouts[0], &npt_test_space, &other,
            ok) == 0);
    rv_host(1, &other);
    other.vm_hsave_pa = layouts[1].vmcb_pa;
    REQUIRE(rv_entry_is(1, &capability, &layouts[1], &npt_test_space, &other,
            audit) == 0);
    other.vm_hsave_pa = layouts[1].vmcb_pa + UINT64_C(0x1000);
    REQUIRE(rv_entry_is(1, &capability, &layouts[1], &npt_test_space, &other,
            ok) == 0);
    /* The page after the MSRPM, where this layout has the IOPM: accepted
     * once the IOPM (layout and VMCB alike) moves to 08036000h. */
    memcpy(&layout, &layouts[0], sizeof(layout));
    layout.iopm_pa = UINT64_C(0x08036000);
    rv_put(0, LAPISID_VMCB_IOPM_BASE_PA, layout.iopm_pa);
    memcpy(&other, &host, sizeof(other));
    other.vm_hsave_pa = layouts[0].msrpm_pa + LAPISID_SVM_MSRPM_SIZE;
    REQUIRE(rv_entry_is(0, &capability, &layout, &npt_test_space, &other,
            ok) == 0);
    other.vm_hsave_pa = layout.iopm_pa;
    REQUIRE(rv_entry_is(0, &capability, &layout, &npt_test_space, &other,
            audit) == 0);
    rv_put(0, LAPISID_VMCB_IOPM_BASE_PA, layouts[0].iopm_pa);
    /* N_CR3 itself, in a space whose root is not its first table (which
     * the audit refuses but the lookup does not see): refused at 08036000h,
     * while the page after it passes every check. */
    memcpy(&space, &npt_test_space, sizeof(space));
    memcpy(&layout, &layouts[0], sizeof(layout));
    space.root_pa = UINT64_C(0x08036000);
    layout.nested_cr3_pa = space.root_pa;
    rv_put(0, LAPISID_VMCB_N_CR3, space.root_pa);
    other.vm_hsave_pa = space.root_pa;
    REQUIRE(rv_entry_is(0, &capability, &layout, &space, &other,
            audit) == 0);
    other.vm_hsave_pa = space.pool[0].physical_address;
    REQUIRE(rv_entry_is(0, &capability, &layout, &space, &other,
            audit) == 0);
    other.vm_hsave_pa = space.root_pa + UINT64_C(0x1000);
    REQUIRE(rv_entry_is(0, &capability, &layout, &space, &other,
            ok) == 0);
    rv_put(0, LAPISID_VMCB_N_CR3, npt_test_space.root_pa);
    REQUIRE(rv_entry_is(0, &capability, &layouts[0], &npt_test_space, &host,
            ok) == 0);
    /* The control area: check_control's status, then the first flush, no
     * injection and no exit recorded yet. */
    memcpy(&layout, &layouts[0], sizeof(layout));
    layout.guest_asid = 0;
    REQUIRE(rv_entry_is(0, &capability, &layout, &npt_test_space, &host,
            invalid) == 0);
    rv_put(0, LAPISID_VMCB_EVENTINJ, UINT64_C(0x000000008000000e));
    REQUIRE(rv_entry_is(0, &capability, &layouts[0], &npt_test_space, &host,
            audit) == 0);
    for (i = 0; i < 3u; ++i) {
        rv_put(0, LAPISID_VMCB_EVENTINJ, refused_eventinj[i]);
        REQUIRE(lapisid_vmcb_check_control(&capability, &layouts[0],
                &launch_vmcbs[0]) == (i < 2u ? ok : audit));
        REQUIRE(rv_entry_is(0, &capability, &layouts[0], &npt_test_space,
                &host, audit) == 0);
    }
    rv_put(0, LAPISID_VMCB_EVENTINJ, 0);
    REQUIRE(rv_entry_byte_refused(&capability, layouts, &host,
            LAPISID_VMCB_TLB_CONTROL, 0x00) == 0);
    REQUIRE(rv_entry_byte_refused(&capability, layouts, &host,
            LAPISID_VMCB_TLB_CONTROL, 0x01) == 0);
    REQUIRE(rv_entry_byte_refused(&capability, layouts, &host,
            LAPISID_VMCB_TLB_CONTROL, 0x07) == 0);
    /* Without FlushByAsid the first flush is 01h: accepted, while 00h and
     * 03h (reserved there) are refused. */
    memcpy(&flush_all, &capability, sizeof(flush_all));
    flush_all.svm_feature_edx &= ~LAPISID_SVM_EDX_FLUSH_BY_ASID;
    flush_all.npt_change_tlb_control = 0x01;
    launch_vmcbs[0].bytes[LAPISID_VMCB_TLB_CONTROL] = 0x01;
    REQUIRE(rv_entry_is(0, &flush_all, &layouts[0], &npt_test_space, &host,
            ok) == 0);
    launch_vmcbs[0].bytes[LAPISID_VMCB_TLB_CONTROL] = 0x00;
    REQUIRE(rv_entry_is(0, &flush_all, &layouts[0], &npt_test_space, &host,
            audit) == 0);
    launch_vmcbs[0].bytes[LAPISID_VMCB_TLB_CONTROL] = 0x03;
    REQUIRE(rv_entry_is(0, &flush_all, &layouts[0], &npt_test_space, &host,
            audit) == 0);
    REQUIRE(rv_entry_is(0, &capability, &layouts[0], &npt_test_space, &host,
            ok) == 0);
    for (i = 0; i < 8u; ++i)
        REQUIRE(rv_entry_byte_refused(&capability, layouts, &host,
                exit_bytes[i], 0x01) == 0);
    /* The image, byte by byte, and the probe bytes. */
    for (i = 0; i < 11u; ++i)
        REQUIRE(rv_entry_byte_refused(&capability, layouts, &host,
                image_offsets[i], image_values[i]) == 0);
    for (i = 0; i < 4u; ++i) {
        memcpy(launch_probe_page, refused_probes[i], 3);
        REQUIRE(rv_entry_is(0, &capability, &layouts[0], &npt_test_space,
                &host, audit) == 0);
    }
    launch_probe_page[0] = 0x0f;
    launch_probe_page[1] = 0x01;
    launch_probe_page[2] = 0xd9;
    REQUIRE(rv_entry_is(0, &capability, &layouts[0], &npt_test_space, &host,
            ok) == 0);
    /* The arguments, refused before the decision, which is COLLECTING
     * here. */
    launch_rv.decision = rv_word(0x3c);
    rv_save((const lapisid_lp_group *)0);
    REQUIRE(lapisid_svm_launch_check_entry(
            (const lapisid_svm_launch_rendezvous *)0, 0, &capability,
            &layouts[0], &npt_test_space, &launch_vmcbs[0], &host) == invalid);
    for (i = 0; i < RV_INVALID_VARIANTS; ++i) {
        rv_invalid(i, &copy);
        REQUIRE(lapisid_svm_launch_check_entry(&copy, 0, &capability,
                &layouts[0], &npt_test_space, &launch_vmcbs[0], &host) ==
                invalid);
    }
    REQUIRE(lapisid_svm_launch_check_entry(&launch_rv, 2, &capability,
            &layouts[0], &npt_test_space, &launch_vmcbs[0], &host) == invalid);
    REQUIRE(lapisid_svm_launch_check_entry(&launch_rv, 0,
            (const lapisid_svm_capability *)0, &layouts[0], &npt_test_space,
            &launch_vmcbs[0], &host) == invalid);
    REQUIRE(lapisid_svm_launch_check_entry(&launch_rv, 0, &capability,
            (const lapisid_vmcb_control_layout *)0, &npt_test_space,
            &launch_vmcbs[0], &host) == invalid);
    REQUIRE(lapisid_svm_launch_check_entry(&launch_rv, 0, &capability,
            &layouts[0], (const lapisid_npt_space *)0, &launch_vmcbs[0],
            &host) == invalid);
    REQUIRE(lapisid_svm_launch_check_entry(&launch_rv, 0, &capability,
            &layouts[0], &npt_test_space, (const lapisid_vmcb *)0, &host) ==
            invalid);
    REQUIRE(lapisid_svm_launch_check_entry(&launch_rv, 0, &capability,
            &layouts[0], &npt_test_space, &launch_vmcbs[0],
            (const lapisid_svm_launch_host_view *)0) == invalid);
    REQUIRE(rv_after((const lapisid_lp_group *)0, ok, 0) == 0);
    REQUIRE(rv_entry_sme() == 0);
    return 0;
}

/* VMCB 0 holds EXITCODE code, EXITINTINFO info, RIP rip and nRIP nrip;
 * check_exit returns status with exactly these in *exit and writes
 * nothing else. */
static int rv_exit_is(uint64_t code, uint64_t info, uint64_t rip,
                      uint64_t nrip, lapisid_status status)
{
    lapisid_svm_launch_exit exit;
    rv_put(0, LAPISID_VMCB_EXITCODE, code);
    rv_put(0, LAPISID_VMCB_EXITINTINFO, info);
    rv_put(0, LAPISID_VMCB_SAVE_RIP, rip);
    rv_put(0, LAPISID_VMCB_NRIP, nrip);
    memset(&exit, RV_SENTINEL, sizeof(exit));
    rv_save((const lapisid_lp_group *)0);
    REQUIRE(lapisid_svm_launch_check_exit(&launch_rv, &launch_vmcbs[0],
            &exit) == status);
    REQUIRE(exit.exit_code == code && exit.exit_int_info == info &&
            exit.guest_rip == rip && exit.next_rip == nrip);
    return rv_after((const lapisid_lp_group *)0, LAPISID_STATUS_OK, 0);
}

static int rv_exit_refused(const lapisid_svm_launch_rendezvous *rv,
                           const lapisid_vmcb *vmcb,
                           lapisid_svm_launch_exit *exit)
{
    rv_save((const lapisid_lp_group *)0);
    REQUIRE(lapisid_svm_launch_check_exit(rv, vmcb, exit) ==
            LAPISID_STATUS_INVALID_ARGUMENT);
    return rv_after((const lapisid_lp_group *)0, LAPISID_STATUS_OK, 0);
}

static int test_svm_launch_check_exit(void)
{
    const lapisid_status ok = LAPISID_STATUS_OK;
    const lapisid_status audit = LAPISID_STATUS_AUDIT_REQUIRED;
    static const uint64_t refused_codes[6] = {
        ~UINT64_C(0), 0x7f, 0x63, 0x400, UINT64_C(0x100000081), 0x80
    };
    lapisid_svm_launch_rendezvous copy;
    lapisid_svm_launch_rendezvous *scratch;
    lapisid_svm_launch_exit exit;
    uint32_t i;
    REQUIRE(rv_init(launch_slots, 2, RV_RIP) == 0);
    memset(launch_vmcbs, 0, sizeof(launch_vmcbs));
    REQUIRE(lapisid_svm_launch_probe_write(&launch_rv, &launch_vmcbs[0]) ==
            ok);
    REQUIRE(rv_exit_is(0x81, 0, 0x7000, 0x7003, ok) == 0);
    REQUIRE(rv_exit_is(0x81, 2, 0x7000, 0x7003, ok) == 0);
    REQUIRE(rv_exit_is(0x81, UINT64_C(0xffffffff7fffffff), 0x7000, 0x7003,
            ok) == 0);
    for (i = 0; i < 6u; ++i)
        REQUIRE(rv_exit_is(refused_codes[i], 0, 0x7000, 0x7003, audit) == 0);
    REQUIRE(rv_exit_is(0x81, 0x80000000, 0x7000, 0x7003, audit) == 0);
    REQUIRE(rv_exit_is(0x81, UINT64_C(0x0000000080000b0e), 0x7000, 0x7003,
            audit) == 0);
    REQUIRE(rv_exit_is(0x81, 0, 0x7001, 0x7003, audit) == 0);
    REQUIRE(rv_exit_is(0x81, 0, 0x7000, 0x7002, audit) == 0);
    REQUIRE(rv_exit_is(0x81, 0, 0x7000, 0x7004, audit) == 0);
    REQUIRE(rv_exit_is(0x81, 0, 0x7000, 0, audit) == 0);
    REQUIRE(rv_exit_is(0x81, 0, UINT64_C(0x100007000), 0x7003, audit) == 0);
    /* Refusals leave *exit alone. */
    REQUIRE(rv_exit_is(0x81, 0, 0x7000, 0x7003, ok) == 0);
    memset(&exit, RV_SENTINEL, sizeof(exit));
    REQUIRE(rv_exit_refused((const lapisid_svm_launch_rendezvous *)0,
            &launch_vmcbs[0], &exit) == 0);
    for (i = 0; i < RV_INVALID_VARIANTS; ++i) {
        rv_invalid(i, &copy);
        REQUIRE(rv_exit_refused(&copy, &launch_vmcbs[0], &exit) == 0);
    }
    REQUIRE(rv_exit_refused(&launch_rv, (const lapisid_vmcb *)0, &exit) == 0);
    REQUIRE(rv_exit_refused(&launch_rv, &launch_vmcbs[0],
            (lapisid_svm_launch_exit *)0) == 0);
    REQUIRE(rv_exit_refused(&launch_rv, &launch_vmcbs[0],
            (lapisid_svm_launch_exit *)(void *)
            &launch_vmcbs[0].bytes[LAPISID_VMCB_EXITCODE]) == 0);
    REQUIRE(rv_exit_refused(&launch_rv, &launch_vmcbs[1],
            (lapisid_svm_launch_exit *)(void *)
            &launch_vmcbs[0].bytes[0xfe8]) == 0);
    REQUIRE(rv_exit_refused(&launch_rv, &launch_vmcbs[0],
            (lapisid_svm_launch_exit *)(void *)
            &launch_vmcbs[0].bytes[0xff8]) == 0);
    REQUIRE(rv_exit_refused(&launch_rv, &launch_vmcbs[0],
            (lapisid_svm_launch_exit *)(void *)
            ((uint8_t *)&launch_rv + 16)) == 0);
    REQUIRE(sources_bytes_are(&exit, sizeof(exit), RV_SENTINEL));
    /* An exit record just outside the VMCB page is accepted. */
    REQUIRE(lapisid_svm_launch_check_exit(&launch_rv, &launch_vmcbs[1],
            (lapisid_svm_launch_exit *)(void *)
            &launch_vmcbs[0].bytes[0xfe0]) == audit);
    REQUIRE(lapisid_svm_launch_check_exit(&launch_rv, &launch_vmcbs[0],
            (lapisid_svm_launch_exit *)(void *)&launch_vmcbs[1].bytes[0]) ==
            ok);
    /* Exit records on either side of a rendezvous: eight bytes of overlap
     * are refused, adjacency accepted. */
    scratch = rv_scratch();
    REQUIRE(scratch != (lapisid_svm_launch_rendezvous *)0);
    REQUIRE(rv_exit_refused(scratch, &launch_vmcbs[0],
            rv_scratch_at(1024 - 24)) == 0);
    REQUIRE(rv_exit_refused(scratch, &launch_vmcbs[0],
            rv_scratch_at(1024 + 40)) == 0);
    REQUIRE(lapisid_svm_launch_check_exit(scratch, &launch_vmcbs[0],
            rv_scratch_at(1024 - 32)) == ok);
    REQUIRE(lapisid_svm_launch_check_exit(scratch, &launch_vmcbs[0],
            rv_scratch_at(1024 + 48)) == ok);
    /* The slot array and the probe bytes: the same rendezvous with its
     * probe bytes at byte 2214. Eight bytes over either end of the slots,
     * the first two probe bytes, or the last one alone, are refused; the
     * records beside them are accepted. */
    REQUIRE(lapisid_svm_launch_initialize(rv_scratch_rv(1024),
            rv_scratch_slots(2048), 2, RV_EPOCH,
            (uint8_t *)rv_scratch_at(2214), RV_RIP, launch_pat) == ok);
    scratch = rv_scratch_rv(1024);
    REQUIRE(rv_exit_refused(scratch, &launch_vmcbs[0],
            rv_scratch_at(2048 - 24)) == 0);
    REQUIRE(rv_exit_refused(scratch, &launch_vmcbs[0],
            rv_scratch_at(2048 + 128 - 8)) == 0);
    REQUIRE(rv_exit_refused(scratch, &launch_vmcbs[0],
            rv_scratch_at(2184)) == 0);
    REQUIRE(rv_exit_refused(scratch, &launch_vmcbs[0],
            rv_scratch_at(2216)) == 0);
    REQUIRE(lapisid_svm_launch_check_exit(scratch, &launch_vmcbs[0],
            rv_scratch_at(2048 - 32)) == ok);
    REQUIRE(lapisid_svm_launch_check_exit(scratch, &launch_vmcbs[0],
            rv_scratch_at(2048 + 128)) == ok);
    REQUIRE(lapisid_svm_launch_check_exit(scratch, &launch_vmcbs[0],
            rv_scratch_at(2224)) == ok);
    return 0;
}

/* Both LPs prepared and released, and the LPs in entered ran their probe
 * with EXITCODE 81h. */
static int rv_entered(lapisid_lp_group *group,
                      const lapisid_svm_capability *capability,
                      const lapisid_vmcb_control_layout *layouts,
                      uint32_t entered)
{
    uint32_t lp;
    REQUIRE(rv_prepare(group, layouts, RV_RIP) == 0);
    REQUIRE(lapisid_svm_launch_release(&launch_rv, group, &npt_test_space,
            &launch_msrpm, &launch_iopm) == LAPISID_STATUS_OK);
    for (lp = 0; lp < 2u; ++lp) {
        if (((entered >> lp) & 1u) != 0u)
            REQUIRE(rv_enter(lp, capability, layouts, 0x81) == 0);
    }
    return 0;
}

static int rv_commit_is(lapisid_svm_launch_rendezvous *rv,
                        lapisid_lp_group *group, lapisid_status status,
                        lapisid_status recorded, uint32_t failed_lp)
{
    rv_save(group);
    REQUIRE(lapisid_svm_launch_commit(rv, group) == status);
    return rv_after(group, recorded, failed_lp);
}

static int test_svm_launch_commit(void)
{
    const lapisid_status ok = LAPISID_STATUS_OK;
    const lapisid_status invalid = LAPISID_STATUS_INVALID_ARGUMENT;
    const lapisid_status audit = LAPISID_STATUS_AUDIT_REQUIRED;
    const uint32_t unknown = LAPISID_LP_INDEX_UNKNOWN;
    static const uint32_t refused_words[4] = {0x3c, 0xc3, 0xa5, 0};
    lapisid_svm_capability capability;
    lapisid_vmcb_control_layout layouts[2];
    const lapisid_vmcb *vmcbs[2];
    lapisid_lp_group group;
    lapisid_svm_launch_rendezvous copy;
    lapisid_svm_launch_exit exit;
    uint32_t i;
    REQUIRE(rv_fixture(&capability, layouts, vmcbs, &group) == 0);
    REQUIRE(rv_entered(&group, &capability, layouts, 3) == 0);
    rv_save(&group);
    REQUIRE(lapisid_svm_launch_commit(&launch_rv, &group) == ok);
    REQUIRE(group.phase == LAPISID_LP_GROUP_ACTIVE &&
            group.active_count == 2 && group.prepared_count == 2 &&
            launch_states[0].phase == LAPISID_LP_ACTIVE &&
            launch_states[1].phase == LAPISID_LP_ACTIVE &&
            launch_rv.decision == UINT64_C(0x01020304000000a5));
    REQUIRE(memcmp(rv_before.slots, launch_slots, sizeof(launch_slots)) == 0 &&
            memcmp(rv_before.probe, launch_probe_page,
                   sizeof(launch_probe_page)) == 0);
    /* An ACTIVE group is never written again. */
    REQUIRE(rv_commit_is(&launch_rv, &group, audit, ok, 0) == 0);
    REQUIRE(rv_entered(&group, &capability, layouts, 3) == 0);
    rv_save(&group);
    REQUIRE(lapisid_svm_launch_commit(&launch_rv, (lapisid_lp_group *)0) ==
            invalid);
    REQUIRE(rv_after(&group, ok, 0) == 0);
    group.phase = LAPISID_LP_GROUP_ACTIVE;
    REQUIRE(rv_commit_is(&launch_rv, &group, audit, ok, 0) == 0);
    /* The rendezvous, the decision and the group state. */
    REQUIRE(rv_entered(&group, &capability, layouts, 3) == 0);
    REQUIRE(rv_commit_is((lapisid_svm_launch_rendezvous *)0, &group, invalid,
            invalid, unknown) == 0);
    for (i = 0; i < RV_INVALID_VARIANTS; ++i) {
        REQUIRE(rv_entered(&group, &capability, layouts, 3) == 0);
        rv_invalid(i, &copy);
        REQUIRE(rv_commit_is(&copy, &group, invalid, invalid, unknown) == 0);
    }
    for (i = 0; i < 4u; ++i) {
        REQUIRE(rv_entered(&group, &capability, layouts, 3) == 0);
        launch_rv.decision = refused_words[i] == 0 ? 0 :
            rv_word(refused_words[i]);
        REQUIRE(rv_commit_is(&launch_rv, &group, audit, audit, unknown) == 0);
    }
    for (i = 0; i < RV_GROUP_FORGERIES; ++i) {
        REQUIRE(rv_entered(&group, &capability, layouts, 3) == 0);
        rv_forge_group(&group, i);
        REQUIRE(rv_commit_is(&launch_rv, &group, audit, audit, unknown) == 0);
    }
    /* Every LP is checked before any is marked. */
    REQUIRE(rv_entered(&group, &capability, layouts, 1) == 0);
    REQUIRE(rv_commit_is(&launch_rv, &group, LAPISID_STATUS_NOT_INITIALIZED,
            LAPISID_STATUS_NOT_INITIALIZED, 1) == 0);
    REQUIRE(rv_entered(&group, &capability, layouts, 2) == 0);
    memset(&exit, 0, sizeof(exit));
    exit.exit_code = 0x7f;
    REQUIRE(lapisid_svm_launch_publish(&launch_rv, 0,
            LAPISID_SVM_LAUNCH_KIND_ENTRY_FAILED, LAPISID_STATUS_UNSUPPORTED,
            layouts[0].vmcb_pa, &exit) == ok);
    rv_seal_both(1, rv_seal(1, 9));
    REQUIRE(rv_commit_is(&launch_rv, &group, LAPISID_STATUS_UNSUPPORTED,
            LAPISID_STATUS_UNSUPPORTED, 0) == 0);
    REQUIRE(rv_entered(&group, &capability, layouts, 3) == 0);
    rv_seal_both(1, rv_seal(1, 9));
    REQUIRE(rv_commit_is(&launch_rv, &group, audit, audit, 1) == 0);
    REQUIRE(rv_entered(&group, &capability, layouts, 3) == 0);
    launch_states[1].control_page_pa = UINT64_C(0x08022000);
    REQUIRE(rv_commit_is(&launch_rv, &group, audit, audit, 1) == 0);
    REQUIRE(rv_entered(&group, &capability, layouts, 3) == 0);
    launch_states[1].phase = LAPISID_LP_CLEANUP_FAILED;
    REQUIRE(rv_commit_is(&launch_rv, &group, audit, audit, 1) == 0);
    REQUIRE(rv_entered(&group, &capability, layouts, 3) == 0);
    launch_states[0].phase = LAPISID_LP_EMPTY;
    REQUIRE(rv_commit_is(&launch_rv, &group, audit, audit, 0) == 0);
    return 0;
}

static int rv_abort_refused(lapisid_svm_launch_rendezvous *rv,
                            lapisid_lp_group *group, uint32_t failed_lp,
                            uint32_t failure, lapisid_status status)
{
    rv_save(group);
    REQUIRE(lapisid_svm_launch_abort(rv, group, failed_lp,
            (lapisid_status)failure) == status);
    return rv_after(group, LAPISID_STATUS_OK, 0);
}

/* abort records failure against failed_lp, or keeps the group's earlier
 * failure, and leaves ABORT as the decision. */
static int rv_abort_ok(lapisid_lp_group *group, uint32_t failed_lp,
                       uint32_t failure, uint32_t kept_lp, uint32_t kept)
{
    rv_save(group);
    REQUIRE(lapisid_svm_launch_abort(&launch_rv, group, failed_lp,
            (lapisid_status)failure) == LAPISID_STATUS_OK);
    REQUIRE(launch_rv.decision == UINT64_C(0x01020304000000c3) &&
            group->failed_logical_processor == kept_lp &&
            (uint32_t)group->launch_failure == kept);
    /* The decision word and the group's failure record, nothing else. */
    rv_before.rv.decision = UINT64_C(0x01020304000000c3);
    return rv_after(group, (lapisid_status)failure, failed_lp);
}

static int test_svm_launch_abort(void)
{
    const lapisid_status invalid = LAPISID_STATUS_INVALID_ARGUMENT;
    const lapisid_status audit = LAPISID_STATUS_AUDIT_REQUIRED;
    const uint32_t unknown = LAPISID_LP_INDEX_UNKNOWN;
    lapisid_svm_capability capability;
    lapisid_vmcb_control_layout layouts[2];
    const lapisid_vmcb *vmcbs[2];
    lapisid_lp_group group;
    lapisid_svm_launch_rendezvous copy;
    lp_cleanup_log log;
    uint32_t failure;
    uint32_t i;
    REQUIRE(rv_fixture(&capability, layouts, vmcbs, &group) == 0);
    /* From COLLECTING, every failure status; again from ABORT keeps the
     * first failure. */
    for (failure = 1; failure <= 5u; ++failure) {
        REQUIRE(rv_prepare(&group, layouts, RV_RIP) == 0);
        REQUIRE(rv_abort_ok(&group, 1, failure, 1, failure) == 0);
        REQUIRE(group.phase == LAPISID_LP_GROUP_ROLLBACK_REQUIRED);
        REQUIRE(rv_abort_ok(&group, 0, 4, 1, failure) == 0);
    }
    /* From RELEASE: the dry run's (UNKNOWN, BOOT_NOT_AVAILABLE). */
    REQUIRE(rv_prepare(&group, layouts, RV_RIP) == 0);
    REQUIRE(lapisid_svm_launch_release(&launch_rv, &group, &npt_test_space,
            &launch_msrpm, &launch_iopm) == LAPISID_STATUS_OK);
    REQUIRE(rv_abort_ok(&group, unknown, 5, unknown, 5) == 0);
    /* A group whose rollback failed may abort again. */
    REQUIRE(rv_prepare(&group, layouts, RV_RIP) == 0);
    REQUIRE(lapisid_lp_group_fail(&group, 0, audit) == LAPISID_STATUS_OK);
    group.phase = LAPISID_LP_GROUP_ROLLBACK_FAILED;
    REQUIRE(rv_abort_ok(&group, 1, 3, 0, 4) == 0);
    /* Refusals write nothing at all. */
    REQUIRE(rv_prepare(&group, layouts, RV_RIP) == 0);
    REQUIRE(rv_abort_refused((lapisid_svm_launch_rendezvous *)0, &group, 0, 4,
            invalid) == 0);
    rv_save(&group);
    REQUIRE(lapisid_svm_launch_abort(&launch_rv, (lapisid_lp_group *)0, 0,
            audit) == invalid);
    REQUIRE(rv_after(&group, LAPISID_STATUS_OK, 0) == 0);
    for (i = 0; i < RV_INVALID_VARIANTS; ++i) {
        rv_invalid(i, &copy);
        REQUIRE(rv_abort_refused(&copy, &group, 0, 4, invalid) == 0);
    }
    REQUIRE(rv_abort_refused(&launch_rv, &group, 0, 0, invalid) == 0);
    REQUIRE(rv_abort_refused(&launch_rv, &group, 0, 6, invalid) == 0);
    REQUIRE(rv_abort_refused(&launch_rv, &group, 2, 4, invalid) == 0);
    REQUIRE(rv_abort_refused(&launch_rv, &group, UINT32_MAX - 1u, 4,
            invalid) == 0);
    launch_rv.decision = rv_word(0xa5);
    REQUIRE(rv_abort_refused(&launch_rv, &group, 0, 0, invalid) == 0);
    REQUIRE(rv_abort_refused(&launch_rv, &group, 0, 6, invalid) == 0);
    REQUIRE(rv_abort_refused(&launch_rv, &group, 2, 4, invalid) == 0);
    launch_rv.decision = rv_word(0x3c);
    group.phase = LAPISID_LP_GROUP_ACTIVE;
    REQUIRE(rv_abort_refused(&launch_rv, &group, 0, 4, audit) == 0);
    group.phase = LAPISID_LP_GROUP_PREPARING;
    for (i = 0; i < 5u; ++i) {
        const uint64_t e = (uint64_t)RV_EPOCH << 32;
        const uint64_t words[5] = {
            rv_word(0xa5), 0, LAPISID_SVM_LAUNCH_WORD(RV_EPOCH + 1u, 0xc3u),
            e | 0x3du, LAPISID_SVM_LAUNCH_WORD(RV_EPOCH - 1u, 0x3cu)
        };
        launch_rv.decision = words[i];
        REQUIRE(rv_abort_refused(&launch_rv, &group, 0, 4, audit) == 0);
    }
    launch_rv.decision = rv_word(0x3c);
    group.backend = LAPISID_BACKEND_VMX;
    REQUIRE(rv_abort_refused(&launch_rv, &group, 0, 4, audit) == 0);
    group.backend = LAPISID_BACKEND_SVM;
    group.logical_processor_count = 3;
    REQUIRE(rv_abort_refused(&launch_rv, &group, 0, 4, audit) == 0);
    group.logical_processor_count = 2;
    group.phase = (lapisid_lp_group_phase)9;
    REQUIRE(rv_abort_refused(&launch_rv, &group, 0, 4, audit) == 0);
    group.phase = LAPISID_LP_GROUP_PREPARING;
    memset(&log, 0, sizeof(log));
    log.fail_index = UINT32_MAX;
    REQUIRE(lapisid_lp_group_rollback(&group, record_lp_cleanup, &log) ==
            LAPISID_STATUS_OK && group.phase == LAPISID_LP_GROUP_ROLLED_BACK);
    REQUIRE(rv_abort_refused(&launch_rv, &group, 0, 4, audit) == 0);
    return 0;
}

static int rv_cleanup_is(void *context, uint32_t lp, uint32_t record_lp,
                         lapisid_status status)
{
    lapisid_lp_state state;
    memset(&state, 0, sizeof(state));
    state.logical_processor_index = record_lp;
    rv_save((const lapisid_lp_group *)0);
    REQUIRE(lapisid_svm_launch_cleanup_check(lp, &state, context) == status);
    return rv_after((const lapisid_lp_group *)0, LAPISID_STATUS_OK, 0);
}

static int test_svm_launch_cleanup(void)
{
    const lapisid_status ok = LAPISID_STATUS_OK;
    const lapisid_status invalid = LAPISID_STATUS_INVALID_ARGUMENT;
    const lapisid_status audit = LAPISID_STATUS_AUDIT_REQUIRED;
    lapisid_svm_capability capability;
    lapisid_vmcb_control_layout layouts[2];
    const lapisid_vmcb *vmcbs[2];
    lapisid_lp_group group;
    lapisid_svm_launch_rendezvous copy;
    lapisid_lp_state state;
    uint32_t i;
    REQUIRE(rv_fixture(&capability, layouts, vmcbs, &group) == 0);
    REQUIRE(rv_entered(&group, &capability, layouts, 3) == 0);
    REQUIRE(lapisid_svm_launch_abort(&launch_rv, &group,
            LAPISID_LP_INDEX_UNKNOWN, LAPISID_STATUS_BOOT_NOT_AVAILABLE) == ok);
    /* LP 1 has not cleaned up: its record stays, LP 0's is released. */
    REQUIRE(rv_publish(0, LAPISID_SVM_LAUNCH_KIND_CLEANED) == ok);
    REQUIRE(lapisid_lp_group_rollback(&group, lapisid_svm_launch_cleanup_check,
            &launch_rv) == LAPISID_STATUS_NOT_INITIALIZED);
    REQUIRE(group.phase == LAPISID_LP_GROUP_ROLLBACK_FAILED &&
            group.prepared_count == 1 &&
            group.launch_failure == LAPISID_STATUS_BOOT_NOT_AVAILABLE &&
            launch_states[0].phase == LAPISID_LP_EMPTY &&
            launch_states[1].phase == LAPISID_LP_CLEANUP_FAILED);
    REQUIRE(rv_publish(1, LAPISID_SVM_LAUNCH_KIND_CLEANED) == ok);
    REQUIRE(lapisid_lp_group_rollback(&group, lapisid_svm_launch_cleanup_check,
            &launch_rv) == ok);
    REQUIRE(group.phase == LAPISID_LP_GROUP_ROLLED_BACK &&
            group.prepared_count == 0 &&
            group.failed_logical_processor == LAPISID_LP_INDEX_UNKNOWN &&
            group.launch_failure == LAPISID_STATUS_BOOT_NOT_AVAILABLE);
    /* Each verdict of the CLEANED stage, directly. */
    REQUIRE(rv_cleanup_is(&launch_rv, 1, 1, ok) == 0);
    rv_write(1, LAPISID_SVM_LAUNCH_KIND_ENTERED);
    REQUIRE(rv_cleanup_is(&launch_rv, 1, 1,
            LAPISID_STATUS_NOT_INITIALIZED) == 0);
    rv_write(1, LAPISID_SVM_LAUNCH_KIND_CLEANUP_FAILED);
    REQUIRE(rv_cleanup_is(&launch_rv, 1, 1, audit) == 0);
    launch_slots[1].status = LAPISID_STATUS_UNSUPPORTED;
    REQUIRE(rv_cleanup_is(&launch_rv, 1, 1, LAPISID_STATUS_UNSUPPORTED) == 0);
    rv_write(1, LAPISID_SVM_LAUNCH_KIND_CLEANED);
    rv_seal_both(1, rv_seal(1, 9));
    REQUIRE(rv_cleanup_is(&launch_rv, 1, 1, audit) == 0);
    rv_write(1, LAPISID_SVM_LAUNCH_KIND_CLEANED);
    REQUIRE(rv_cleanup_is(&launch_rv, 1, 0, audit) == 0);
    launch_rv.decision = rv_word(0x5a);
    REQUIRE(rv_cleanup_is(&launch_rv, 1, 1, audit) == 0);
    launch_rv.decision = rv_word(0xc3);
    REQUIRE(rv_cleanup_is(&launch_rv, 1, 1, ok) == 0);
    REQUIRE(rv_cleanup_is((void *)0, 1, 1, invalid) == 0);
    REQUIRE(rv_cleanup_is(&launch_rv, 2, 2, invalid) == 0);
    for (i = 0; i < RV_INVALID_VARIANTS; ++i) {
        rv_invalid(i, &copy);
        copy.decision = LAPISID_SVM_LAUNCH_WORD(copy.epoch, 0xc3u);
        REQUIRE(rv_cleanup_is(&copy, 0, 0, invalid) == 0);
    }
    memset(&state, 0, sizeof(state));
    REQUIRE(lapisid_svm_launch_cleanup_check(0, (const lapisid_lp_state *)0,
            &launch_rv) == invalid);
    REQUIRE(lapisid_svm_launch_cleanup_check(0, &state, &launch_rv) == ok);
    return 0;
}

/* No LP record of group is ACTIVE. */
static int rv_none_active(const lapisid_lp_group *group)
{
    REQUIRE(group->active_count == 0 &&
            group->phase != LAPISID_LP_GROUP_ACTIVE &&
            launch_states[0].phase != LAPISID_LP_ACTIVE &&
            launch_states[1].phase != LAPISID_LP_ACTIVE);
    return 0;
}

static int rv_wait_for(uint32_t stage, uint64_t now, uint32_t verdict,
                       uint32_t published_ok, uint32_t failed_lp,
                       uint32_t failure)
{
    lapisid_svm_launch_progress progress;
    REQUIRE(lapisid_svm_launch_wait(&launch_rv,
            (lapisid_svm_launch_stage)stage, now, 100, &progress) ==
            LAPISID_STATUS_OK);
    REQUIRE(progress.verdict == verdict &&
            progress.published_ok == published_ok &&
            progress.failed_logical_processor == failed_lp &&
            progress.failure == failure);
    return 0;
}

/* After abort: each LP waiting at its point sees ABORT and cleans up, the
 * BSP's CLEANED wait completes and the rollback ends ROLLED_BACK with
 * failure against failed_lp. */
static int rv_cleaned_up(lapisid_lp_group *group, uint32_t point0,
                         uint32_t point1, uint32_t failed_lp,
                         lapisid_status failure)
{
    REQUIRE(lapisid_svm_launch_lp_decision(&launch_rv,
            (lapisid_svm_launch_point)point0) == LAPISID_SVM_LAUNCH_ACT_ABORT &&
            lapisid_svm_launch_lp_decision(&launch_rv,
            (lapisid_svm_launch_point)point1) == LAPISID_SVM_LAUNCH_ACT_ABORT);
    REQUIRE(rv_wait_for(3, 200, 3, 0, 0, 2) == 0);
    REQUIRE(rv_publish(0, LAPISID_SVM_LAUNCH_KIND_CLEANED) ==
            LAPISID_STATUS_OK &&
            rv_publish(1, LAPISID_SVM_LAUNCH_KIND_CLEANED) ==
            LAPISID_STATUS_OK);
    REQUIRE(rv_wait_for(3, 200, 2, 2, LAPISID_LP_INDEX_UNKNOWN, 0) == 0);
    REQUIRE(lapisid_lp_group_rollback(group, lapisid_svm_launch_cleanup_check,
            &launch_rv) == LAPISID_STATUS_OK);
    REQUIRE(group->phase == LAPISID_LP_GROUP_ROLLED_BACK &&
            group->prepared_count == 0 && group->active_count == 0 &&
            group->failed_logical_processor == failed_lp &&
            group->launch_failure == failure &&
            launch_states[0].phase == LAPISID_LP_EMPTY &&
            launch_states[1].phase == LAPISID_LP_EMPTY);
    return 0;
}

static int test_svm_launch_flows(void)
{
    const lapisid_status ok = LAPISID_STATUS_OK;
    const uint32_t unknown = LAPISID_LP_INDEX_UNKNOWN;
    lapisid_svm_capability capability;
    lapisid_vmcb_control_layout layouts[2];
    const lapisid_vmcb *vmcbs[2];
    lapisid_lp_group group;
    lp_cleanup_log log;
    uint32_t lp;
    REQUIRE(rv_fixture(&capability, layouts, vmcbs, &group) == 0);
    /* a. The dry run, end to end. */
    REQUIRE(launch_group(&group, LAPISID_BACKEND_SVM, npt_test_space.root_pa,
            0, layouts) == 0);
    REQUIRE(rv_init(launch_slots, 2, RV_RIP) == 0);
    REQUIRE(rv_wait_for(1, 0, 1, 0, unknown, 0) == 0);
    for (lp = 0; lp < 2u; ++lp) {
        REQUIRE(lapisid_svm_launch_probe_write(&launch_rv,
                &launch_vmcbs[lp]) == ok);
        REQUIRE(lapisid_svm_launch_publish(&launch_rv, lp,
                LAPISID_SVM_LAUNCH_KIND_PREPARED, ok, layouts[lp].vmcb_pa,
                (const lapisid_svm_launch_exit *)0) == ok);
        REQUIRE(lapisid_svm_launch_lp_decision(&launch_rv,
                LAPISID_SVM_LAUNCH_AT_RELEASE) == LAPISID_SVM_LAUNCH_ACT_WAIT);
    }
    REQUIRE(rv_wait_for(1, 0, 2, 2, unknown, 0) == 0);
    REQUIRE(lapisid_svm_launch_apply_prepared(&launch_rv, &group) == ok);
    REQUIRE(launch_expect(&capability, &npt_ledger, &npt_test_space, layouts,
            vmcbs, 2, &group, ok, 0) == 0);
    REQUIRE(lapisid_svm_launch_release(&launch_rv, &group, &npt_test_space,
            &launch_msrpm, &launch_iopm) == ok);
    REQUIRE(rv_none_active(&group) == 0);
    REQUIRE(rv_wait_for(2, 0, 1, 0, unknown, 0) == 0);
    for (lp = 0; lp < 2u; ++lp)
        REQUIRE(rv_enter(lp, &capability, layouts, 0x81) == 0);
    REQUIRE(rv_wait_for(2, 0, 2, 2, unknown, 0) == 0);
    REQUIRE(rv_none_active(&group) == 0);
    REQUIRE(lapisid_svm_launch_abort(&launch_rv, &group, unknown,
            LAPISID_STATUS_BOOT_NOT_AVAILABLE) == ok);
    REQUIRE(rv_none_active(&group) == 0);
    REQUIRE(rv_cleaned_up(&group, 2, 2, unknown,
            LAPISID_STATUS_BOOT_NOT_AVAILABLE) == 0);
    /* b. The commit path: every LP proceeds, and abort is refused. */
    REQUIRE(rv_entered(&group, &capability, layouts, 3) == 0);
    REQUIRE(rv_wait_for(2, 0, 2, 2, unknown, 0) == 0);
    REQUIRE(lapisid_svm_launch_commit(&launch_rv, &group) == ok);
    REQUIRE(lapisid_svm_launch_lp_decision(&launch_rv,
            LAPISID_SVM_LAUNCH_AT_COMMIT) == LAPISID_SVM_LAUNCH_ACT_PROCEED &&
            lapisid_svm_launch_lp_decision(&launch_rv,
            LAPISID_SVM_LAUNCH_AT_RELEASE) == LAPISID_SVM_LAUNCH_ACT_WAIT &&
            lapisid_svm_launch_lp_decision(&launch_rv,
            LAPISID_SVM_LAUNCH_AT_ABORT) == LAPISID_SVM_LAUNCH_ACT_WAIT);
    REQUIRE(rv_abort_refused(&launch_rv, &group, 0, 4,
            LAPISID_STATUS_AUDIT_REQUIRED) == 0);
    group.phase = LAPISID_LP_GROUP_PREPARING;
    REQUIRE(rv_abort_refused(&launch_rv, &group, 0, 4,
            LAPISID_STATUS_AUDIT_REQUIRED) == 0);
    /* c. LP 1 fails to prepare: nothing was marked, so no record is
     * visited. */
    REQUIRE(launch_group(&group, LAPISID_BACKEND_SVM, npt_test_space.root_pa,
            0, layouts) == 0);
    REQUIRE(rv_init(launch_slots, 2, RV_RIP) == 0);
    REQUIRE(lapisid_svm_launch_probe_write(&launch_rv, &launch_vmcbs[0]) ==
            ok);
    REQUIRE(rv_publish(0, LAPISID_SVM_LAUNCH_KIND_PREPARED) == ok);
    REQUIRE(rv_publish(1, LAPISID_SVM_LAUNCH_KIND_PREPARE_FAILED) == ok);
    REQUIRE(rv_wait_for(1, 0, 4, 1, 1, 3) == 0);
    REQUIRE(lapisid_svm_launch_abort(&launch_rv, &group, 1,
            LAPISID_STATUS_UNSUPPORTED) == ok);
    REQUIRE(lapisid_svm_launch_lp_decision(&launch_rv,
            LAPISID_SVM_LAUNCH_AT_RELEASE) == LAPISID_SVM_LAUNCH_ACT_ABORT &&
            lapisid_svm_launch_lp_decision(&launch_rv,
            LAPISID_SVM_LAUNCH_AT_ABORT) == LAPISID_SVM_LAUNCH_ACT_ABORT);
    REQUIRE(rv_publish(0, LAPISID_SVM_LAUNCH_KIND_CLEANED) == ok &&
            rv_publish(1, LAPISID_SVM_LAUNCH_KIND_CLEANED) == ok);
    REQUIRE(rv_wait_for(3, 0, 2, 2, unknown, 0) == 0);
    memset(&log, 0, sizeof(log));
    log.fail_index = UINT32_MAX;
    REQUIRE(lapisid_lp_group_rollback(&group, record_lp_cleanup, &log) == ok &&
            log.count == 0 && group.phase == LAPISID_LP_GROUP_ROLLED_BACK &&
            group.failed_logical_processor == 1 &&
            group.launch_failure == LAPISID_STATUS_UNSUPPORTED);
    /* d. LP 0's probe ends in a shutdown. */
    REQUIRE(rv_prepare(&group, layouts, RV_RIP) == 0);
    REQUIRE(lapisid_svm_launch_release(&launch_rv, &group, &npt_test_space,
            &launch_msrpm, &launch_iopm) == ok);
    REQUIRE(rv_enter(0, &capability, layouts, 0x7f) == 0);
    REQUIRE(rv_enter(1, &capability, layouts, 0x81) == 0);
    REQUIRE(rv_wait_for(2, 0, 4, 1, 0, 4) == 0);
    REQUIRE(lapisid_svm_launch_abort(&launch_rv, &group, 0,
            LAPISID_STATUS_AUDIT_REQUIRED) == ok);
    REQUIRE(rv_cleaned_up(&group, 3, 2, 0,
            LAPISID_STATUS_AUDIT_REQUIRED) == 0);
    /* e. LP 1 stays silent after the release; it cleans up late. */
    REQUIRE(rv_prepare(&group, layouts, RV_RIP) == 0);
    REQUIRE(lapisid_svm_launch_release(&launch_rv, &group, &npt_test_space,
            &launch_msrpm, &launch_iopm) == ok);
    REQUIRE(rv_enter(0, &capability, layouts, 0x81) == 0);
    REQUIRE(rv_wait_for(2, 99, 1, 1, unknown, 0) == 0);
    REQUIRE(rv_wait_for(2, 100, 3, 1, 1, 2) == 0);
    REQUIRE(lapisid_svm_launch_abort(&launch_rv, &group, 1,
            LAPISID_STATUS_NOT_INITIALIZED) == ok);
    REQUIRE(rv_cleaned_up(&group, 2, 1, 1,
            LAPISID_STATUS_NOT_INITIALIZED) == 0);
    return 0;
}

static int test_svm_launch_many(void)
{
    lapisid_svm_launch_progress progress;
    lapisid_lp_group group;
    uint32_t lp;
    REQUIRE(rv_init(launch_many_slots, LAPISID_LP_MAX_COUNT, RV_RIP) == 0);
    REQUIRE(launch_many_slots[4095].seal_head == UINT64_C(0x01020304000fff01) &&
            launch_many_slots[4095].seal_tail == UINT64_C(0x01020304000fff01));
    REQUIRE(rv_publish(0, LAPISID_SVM_LAUNCH_KIND_PREPARED) ==
            LAPISID_STATUS_OK);
    REQUIRE(lapisid_svm_launch_wait(&launch_rv,
            LAPISID_SVM_LAUNCH_STAGE_PREPARE, 0, 1, &progress) ==
            LAPISID_STATUS_OK &&
            progress.verdict == LAPISID_SVM_LAUNCH_WAIT_CONTINUE &&
            progress.published_ok == 1);
    for (lp = 1; lp < LAPISID_LP_MAX_COUNT; ++lp)
        REQUIRE(rv_publish(lp, LAPISID_SVM_LAUNCH_KIND_PREPARED) ==
                LAPISID_STATUS_OK);
    REQUIRE(launch_many_slots[4095].seal_head == UINT64_C(0x01020304000fff02) &&
            launch_many_slots[4095].seal_tail == UINT64_C(0x01020304000fff02) &&
            launch_many_slots[4095].vmcb_pa == UINT64_C(0x0901f000));
    REQUIRE(lapisid_svm_launch_wait(&launch_rv,
            LAPISID_SVM_LAUNCH_STAGE_PREPARE, 0, 1, &progress) ==
            LAPISID_STATUS_OK &&
            progress.verdict == LAPISID_SVM_LAUNCH_WAIT_COMPLETE &&
            progress.published_ok == LAPISID_LP_MAX_COUNT);
    REQUIRE(lapisid_lp_group_initialize(launch_many_states,
            LAPISID_LP_MAX_COUNT, LAPISID_BACKEND_SVM, &launch_policy,
            UINT64_C(0x9000), &group) == LAPISID_STATUS_OK);
    REQUIRE(lapisid_svm_launch_apply_prepared(&launch_rv, &group) ==
            LAPISID_STATUS_OK);
    REQUIRE(group.prepared_count == LAPISID_LP_MAX_COUNT &&
            launch_many_states[4095].phase == LAPISID_LP_PREPARED &&
            launch_many_states[4095].control_page_pa ==
            UINT64_C(0x0901f000));
    return 0;
}

static int test_svm_launch_rendezvous(void)
{
    REQUIRE(test_svm_launch_layout() == 0);
    REQUIRE(test_svm_launch_initialize() == 0);
    REQUIRE(test_svm_launch_publish() == 0);
    REQUIRE(test_svm_launch_classify() == 0);
    REQUIRE(test_svm_launch_wait() == 0);
    REQUIRE(test_svm_launch_lp_decision() == 0);
    REQUIRE(test_svm_launch_apply_prepared() == 0);
    REQUIRE(test_svm_launch_probe_write() == 0);
    REQUIRE(test_svm_launch_release() == 0);
    REQUIRE(test_svm_launch_check_entry() == 0);
    REQUIRE(test_svm_launch_check_exit() == 0);
    REQUIRE(test_svm_launch_commit() == 0);
    REQUIRE(test_svm_launch_abort() == 0);
    REQUIRE(test_svm_launch_cleanup() == 0);
    REQUIRE(test_svm_launch_flows() == 0);
    REQUIRE(test_svm_launch_many() == 0);
    return 0;
}

int main(void)
{
    REQUIRE(test_uuid() == 0);
    REQUIRE(test_type1() == 0);
    REQUIRE(test_type1_rejects_without_writing() == 0);
    REQUIRE(test_no_implicit_pass_through() == 0);
    REQUIRE(test_cpuid() == 0);
    REQUIRE(test_reference_profile() == 0);
    REQUIRE(test_msr() == 0);
    REQUIRE(test_translation_initialization() == 0);
    REQUIRE(test_translation_ept_mappings() == 0);
    REQUIRE(test_translation_bounds_and_wx() == 0);
    REQUIRE(test_translation_npt_mappings() == 0);
    REQUIRE(test_translation_npt_leaf_permissions() == 0);
    REQUIRE(test_translation_invalidation_policy() == 0);
    REQUIRE(test_lp_state_validation() == 0);
    REQUIRE(test_lp_state_partial_rollback() == 0);
    REQUIRE(test_lp_state_all_lp_rollback_and_retry() == 0);
    REQUIRE(test_lp_state_retry_keeps_active_count() == 0);
    REQUIRE(test_svm_capability_constants() == 0);
    REQUIRE(test_svm_capability_gate() == 0);
    REQUIRE(test_svm_capability_gate_per_lp() == 0);
    REQUIRE(test_svm_capability_gate_review() == 0);
    REQUIRE(test_svm_capability_gate_lab_model() == 0);
    REQUIRE(test_svm_capability_gate_rules() == 0);
    REQUIRE(test_svm_capability_gate_topology() == 0);
    REQUIRE(test_svm_capability_gate_profile_topology() == 0);
    REQUIRE(test_svm_firmware_lp_match() == 0);
    REQUIRE(test_madt_parse_table() == 0);
    REQUIRE(test_madt_parse_structures() == 0);
    REQUIRE(test_madt_check() == 0);
    REQUIRE(test_acpi_snapshot() == 0);
    REQUIRE(test_vmcb_control_initialize() == 0);
    REQUIRE(test_vmcb_control_check() == 0);
    REQUIRE(test_svm_permission_map_layout() == 0);
    REQUIRE(test_svm_msrpm_image() == 0);
    REQUIRE(test_svm_msrpm_floor() == 0);
    REQUIRE(test_svm_iopm_image() == 0);
    REQUIRE(test_svm_permission_map_arguments() == 0);
    REQUIRE(test_svm_permission_maps_with_vmcb() == 0);
    REQUIRE(test_page_ledger_initialize() == 0);
    REQUIRE(test_page_ledger_claim() == 0);
    REQUIRE(test_page_ledger_allocate_release() == 0);
    REQUIRE(test_page_ledger_audit() == 0);
    REQUIRE(test_page_ledger_translation_and_vmcb() == 0);
    REQUIRE(test_npt_space_build() == 0);
    REQUIRE(test_npt_space_lookup() == 0);
    REQUIRE(test_npt_space_audit() == 0);
    REQUIRE(test_npt_space_inputs() == 0);
    REQUIRE(test_npt_space_widths() == 0);
    REQUIRE(test_npt_space_range_edges() == 0);
    REQUIRE(test_npt_space_binding() == 0);
    REQUIRE(test_vmcb_check_launch() == 0);
    REQUIRE(test_vmcb_check_launch_acpi() == 0);
    REQUIRE(test_mtrr_map_build() == 0);
    REQUIRE(test_mtrr_map_failures() == 0);
    REQUIRE(test_mtrr_map_check_and_type() == 0);
    REQUIRE(test_npt_regions_build() == 0);
    REQUIRE(test_npt_regions_check() == 0);
    REQUIRE(test_memory_zones() == 0);
    REQUIRE(test_npt_sources() == 0);
    REQUIRE(test_svm_launch_rendezvous() == 0);
    REQUIRE(test_latency_policy() == 0);
    REQUIRE(test_uefi_exit_status() == 0);
    puts("[PASS] SMBIOS, fail-closed gates, CPU reference profiles, MSR fault policy, unpublished EPT/NPT builders, per-LP state/rollback, SVM capability gate with profile v2 topology, MADT parser and binding check, ACPI snapshot check (synthetic tables) and firmware LP-list match, VMCB control baseline, SVM MSR/IO permission maps (all bits set), protected-page ledger, design-B NPT space and all-LP launch check (built, audited, ledger-bound and checked host-side only; never published; TPM and IOMMU tables refused), all-LP launch rendezvous (sealed slots, decision word, probe image, entry and exit checks, commit and abort; host-side protocol only, no VMRUN), MTRR memory-type map, NPT region list, DRAM/MMIO zones and UEFI memory-map classes (synthetic MTRR, TOP_MEM, IORR, memory-map and device-range values; no MSR or firmware access), latency statistics/budget and UEFI exit status (not hardware activation)");
    return 0;
}
