#include <stdio.h>
#include <string.h>

#include "../../src/firmware/smbios/smbios_table_builder.h"
#include "../../src/vmm/core/lapisid_vmm.h"
#include "../../src/vmm/core/lp_state.h"
#include "../../src/vmm/ept_npt/translation_builder.h"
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
    /* PAT index 6 selects PCD=1/PAT=1. A non-executable NPT leaf also
     * carries NX; P/RW/US remain set for nested guest page-table walks. */
    REQUIRE(lapisid_translation_builder_map_4k(&fixture.builder,
            UINT64_C(0x2000), UINT64_C(0x00500000),
            LAPISID_MEMORY_READ, 6, 0) == LAPISID_STATUS_OK);
    REQUIRE(fixture.tables[0].entries[0] == (UINT64_C(0x08001000) | UINT64_C(7)) &&
            fixture.tables[1].entries[0] == (UINT64_C(0x08002000) | UINT64_C(7)) &&
            fixture.tables[2].entries[0] == (UINT64_C(0x08003000) | UINT64_C(7)));
    REQUIRE(fixture.tables[3].entries[2] ==
            (UINT64_C(0x00500000) | UINT64_C(7) | pat6 | nx));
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
    REQUIRE(fixture.tables[3].entries[4] ==
            (UINT64_C(0x00600000) | UINT64_C(7)));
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
    REQUIRE(test_translation_invalidation_policy() == 0);
    REQUIRE(test_lp_state_validation() == 0);
    REQUIRE(test_lp_state_partial_rollback() == 0);
    REQUIRE(test_lp_state_all_lp_rollback_and_retry() == 0);
    REQUIRE(test_latency_policy() == 0);
    REQUIRE(test_uefi_exit_status() == 0);
    puts("[PASS] SMBIOS, fail-closed gates, CPU reference profiles, MSR fault policy, unpublished EPT/NPT builders, per-LP state/rollback, latency statistics/budget and UEFI exit status (not hardware activation)");
    return 0;
}
