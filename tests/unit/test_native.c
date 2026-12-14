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
    {
        static const uint8_t sample[2] = {0xff, 0x02};
        static const uint8_t zero_sum[2] = {0x5f, 0xa1};
        REQUIRE(lapisid_checksum8(sample, sizeof(sample)) == 0xff);
        REQUIRE(lapisid_checksum8(zero_sum, sizeof(zero_sum)) == 0);
    }
    return 0;
}

static int test_type1(void)
{
    uint8_t output[256];
    size_t written = 0;
    size_t serial_offset;
    memset(output, 0xa5, sizeof(output));
    REQUIRE(lapisid_smbios_type1_build(output, sizeof(output), &written, 0x1234u,
        "LAB-VENDOR", "LAB-PRODUCT", "LAB-V1", "LAB-SERIAL",
        "00112233-4455-6677-8899-aabbccddeeff") == LAPISID_SMBIOS_OK);
    REQUIRE(output[0] == 1 && output[1] == LAPISID_SMBIOS_TYPE1_FORMATTED_LENGTH);
    REQUIRE(output[2] == 0x34 && output[3] == 0x12);
    REQUIRE(output[4] == 1 && output[5] == 2 && output[6] == 3 && output[7] == 4);
    REQUIRE(output[8] == 0x33 && output[9] == 0x22 &&
            output[14] == 0x77 && output[15] == 0x66 && output[23] == 0xff);
    REQUIRE(output[24] == 0 && output[25] == 0 && output[26] == 0);
    serial_offset = LAPISID_SMBIOS_TYPE1_FORMATTED_LENGTH +
                    sizeof("LAB-VENDOR") + sizeof("LAB-PRODUCT") + sizeof("LAB-V1");
    REQUIRE(serial_offset + sizeof("LAB-SERIAL") + 1 == written);
    REQUIRE(strcmp((const char *)(output + serial_offset), "LAB-SERIAL") == 0);
    REQUIRE(output[serial_offset + sizeof("LAB-SERIAL")] == 0);
    REQUIRE(lapisid_smbios_type1_build(output, LAPISID_SMBIOS_TYPE1_FORMATTED_LENGTH,
        &written, 0, "A", "B", "C", "D", "00112233-4455-6677-8899-aabbccddeeff") == LAPISID_SMBIOS_TOO_SMALL);
    REQUIRE(written == 0);
    REQUIRE(lapisid_smbios_type1_build(output, sizeof(output), &written, 0,
        "A", "B", "C", "D", "bad") == LAPISID_SMBIOS_INVALID);
    REQUIRE(written == 0);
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
    REQUIRE(test_no_implicit_pass_through() == 0);
    REQUIRE(test_cpuid() == 0);
    REQUIRE(test_uefi_exit_status() == 0);
    puts("[PASS] SMBIOS serialization, fail-closed gates, CPUID read-through and UEFI exit status (not hardware activation)");
    return 0;
}
