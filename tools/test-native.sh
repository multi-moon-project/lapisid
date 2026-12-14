#!/bin/sh
# Host-only synthetic tests. Does not call CPUID or start any hypervisor.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
CC=${CC:-clang}
BUILD_DIR=$(mktemp -d "${TMPDIR:-/tmp}/lapisid-native.XXXXXX")
trap 'rm -rf "$BUILD_DIR"' EXIT HUP INT TERM
"$CC" -std=c11 -Wall -Wextra -Werror -Wconversion -Wpedantic -O1 \
    "$ROOT/tests/unit/test_native.c" \
    "$ROOT/src/vmm/core/vmm_core.c" \
    "$ROOT/src/vmm/vmexit/dispatch_policy.c" \
    "$ROOT/src/tpm/identity_mediator/tpm_command_policy.c" \
    "$ROOT/src/devices/storage/nvme/request_gate.c" \
    "$ROOT/src/cpu/cpuid_policy/cpuid_policy.c" \
    "$ROOT/src/firmware/smbios/smbios_table_builder.c" \
    -o "$BUILD_DIR/test_native"
"$BUILD_DIR/test_native"
