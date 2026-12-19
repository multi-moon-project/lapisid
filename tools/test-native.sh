#!/bin/sh
# Host-only tests with synthetic data. Starts no hypervisor. Executes the
# CPUID instruction (leaf 0, user mode, read-only) to check read-through and
# prints none of its values.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
CC=${CC:-clang}
BUILD_DIR=$(mktemp -d "${TMPDIR:-/tmp}/lapisid-native.XXXXXX")
trap 'rm -rf "$BUILD_DIR"' EXIT HUP INT TERM
"$CC" -std=c11 -Wall -Wextra -Werror -Wconversion -Wpedantic \
    -Wmissing-prototypes -O1 \
    "$ROOT/tests/unit/test_native.c" \
    "$ROOT/src/vmm/core/vmm_core.c" \
    "$ROOT/src/vmm/core/lp_state.c" \
    "$ROOT/src/vmm/vmx/vmx_backend.c" \
    "$ROOT/src/vmm/svm/svm_backend.c" \
    "$ROOT/src/vmm/svm/svm_capability.c" \
    "$ROOT/src/vmm/svm/vmcb.c" \
    "$ROOT/src/vmm/svm/permission_maps.c" \
    "$ROOT/src/vmm/svm/launch_rendezvous.c" \
    "$ROOT/src/vmm/svm/npt_space.c" \
    "$ROOT/src/vmm/svm/mtrr_map.c" \
    "$ROOT/src/vmm/svm/npt_regions.c" \
    "$ROOT/src/vmm/svm/memory_zones.c" \
    "$ROOT/src/vmm/svm/npt_sources.c" \
    "$ROOT/src/vmm/svm/firmware_lp_match.c" \
    "$ROOT/src/vmm/ept_npt/memory_isolation.c" \
    "$ROOT/src/vmm/ept_npt/translation_builder.c" \
    "$ROOT/src/vmm/ept_npt/page_ownership.c" \
    "$ROOT/src/vmm/vmexit/dispatch_policy.c" \
    "$ROOT/src/vmm/vmexit/latency_policy.c" \
    "$ROOT/src/tpm/identity_mediator/tpm_command_policy.c" \
    "$ROOT/src/devices/storage/nvme/request_gate.c" \
    "$ROOT/src/cpu/cpuid_policy/cpuid_policy.c" \
    "$ROOT/src/cpu/msr_policy/msr_policy.c" \
    "$ROOT/src/cpu/reference_profile/reference_profile.c" \
    "$ROOT/src/firmware/smbios/smbios_table_builder.c" \
    "$ROOT/src/firmware/smbios/firmware_identity.c" \
    "$ROOT/src/crypto/sha256/sha256.c" \
    "$ROOT/src/firmware/acpi/madt.c" \
    "$ROOT/src/firmware/acpi/acpi_tables.c" \
    "$ROOT/src/firmware/platform_record/platform_record.c" \
    "$ROOT/src/boot/uefi_loader/uefi_loader.c" \
    -o "$BUILD_DIR/test_native"
"$BUILD_DIR/test_native"
