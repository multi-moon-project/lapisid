#!/bin/sh
# Windows host only. Runs tests/unit/test_native.c against src/ compiled for
# the MSVC target (x86_64-pc-windows-msvc), so code under _MSC_VER, such as
# the __cpuidex path in cpuid_policy.c, is built and executed. This is Clang
# with the MSVC target, not cl.exe. The test program needs a C runtime, so CC
# must be a Clang whose default target is MinGW-w64 (for example WinLibs).
# Starts no hypervisor; executes CPUID leaf 0 in user mode, prints no values.
# LAPISID_TEST_REQUIRE_MSVC_CPUID makes the build fail if cpuid_policy.c does
# not take the __cpuidex path, so the script cannot pass on the wrong branch.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
CC=${CC:-clang}
case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*) ;;
    *) echo "test-native-msvc-target.sh: Windows host only" >&2; exit 2 ;;
esac
BUILD_DIR=$(mktemp -d "${TMPDIR:-/tmp}/lapisid-msvc-target.XXXXXX")
trap 'rm -rf "$BUILD_DIR"' EXIT HUP INT TERM
# Same sources as tools/test-native.sh; keep the two lists in step.
for src in \
    vmm/core/vmm_core.c \
    vmm/core/lp_state.c \
    vmm/vmx/vmx_backend.c \
    vmm/svm/svm_backend.c \
    vmm/svm/svm_capability.c \
    vmm/svm/vmcb.c \
    vmm/svm/permission_maps.c \
    vmm/svm/launch_rendezvous.c \
    vmm/svm/npt_space.c \
    vmm/svm/mtrr_map.c \
    vmm/svm/npt_regions.c \
    vmm/svm/memory_zones.c \
    vmm/svm/npt_sources.c \
    vmm/svm/firmware_lp_match.c \
    vmm/ept_npt/memory_isolation.c \
    vmm/ept_npt/translation_builder.c \
    vmm/ept_npt/page_ownership.c \
    vmm/vmexit/dispatch_policy.c \
    vmm/vmexit/latency_policy.c \
    tpm/identity_mediator/tpm_command_policy.c \
    devices/storage/nvme/request_gate.c \
    cpu/cpuid_policy/cpuid_policy.c \
    cpu/msr_policy/msr_policy.c \
    cpu/reference_profile/reference_profile.c \
    firmware/smbios/smbios_table_builder.c \
    firmware/smbios/firmware_identity.c \
    crypto/sha256/sha256.c \
    firmware/acpi/madt.c \
    firmware/acpi/acpi_tables.c \
    firmware/platform_record/platform_record.c \
    boot/uefi_loader/uefi_loader.c
do
    "$CC" --target=x86_64-pc-windows-msvc -ffreestanding -fno-autolink \
        -std=c11 -Wall -Wextra -Werror -Wconversion -Wpedantic \
        -Wmissing-prototypes -DLAPISID_TEST_REQUIRE_MSVC_CPUID -O1 \
        -c "$ROOT/src/$src" -o "$BUILD_DIR/$(basename "$src" .c).obj"
done
"$CC" -std=c11 -Wall -Wextra -Werror -Wconversion -Wpedantic \
    -Wmissing-prototypes -O1 \
    "$ROOT/tests/unit/test_native.c" "$BUILD_DIR"/*.obj \
    -o "$BUILD_DIR/test_native_msvc_target.exe"
"$BUILD_DIR/test_native_msvc_target.exe"
