#include <stdio.h>
#include <string.h>

#include "../../src/firmware/smbios/smbios_table_builder.h"
#include "../../src/vmm/core/lapisid_vmm.h"
#include "../../src/vmm/vmexit/dispatch_policy.h"
#include "../../src/tpm/identity_mediator/tpm_command_policy.h"
#include "../../src/devices/storage/nvme/request_gate.h"
#include "../../src/cpu/cpuid_policy/cpuid_policy.h"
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
    lapisid_cpuid_result out = {0, 0, 0, 0};
    lapisid_cpuid_result leaf0 = {1, 2, 3, 4};
    /* Fail-closed: an unaudited CPUID leaf is never copied through at ring -1. */
    REQUIRE(lapisid_cpuid_policy_evaluate(0, &in, &out) == LAPISID_STATUS_AUDIT_REQUIRED);
    REQUIRE(lapisid_cpuid_policy_evaluate(0, (const lapisid_cpuid_result *)0, &out) == LAPISID_STATUS_INVALID_ARGUMENT);
    REQUIRE(lapisid_cpuid_policy_evaluate(0, &in, (lapisid_cpuid_result *)0) == LAPISID_STATUS_INVALID_ARGUMENT);
    /* Evaluate must not fabricate output from input (no silent copy-through). */
    REQUIRE(out.eax == 0 && out.ebx == 0 && out.ecx == 0 && out.edx == 0);
    lapisid_cpuid_policy_reset();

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
    REQUIRE(test_uefi_exit_status() == 0);
    puts("[PASS] SMBIOS serialization, fail-closed gates, CPUID read-through and UEFI exit status (not hardware activation)");
    return 0;
}
