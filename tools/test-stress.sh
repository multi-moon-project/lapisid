#!/bin/sh
# Host-only multi-threaded stress test of the launch rendezvous slot seqlock
# (docs/18 section 25), outside the freestanding gate and the five mandatory
# gates. Writer threads publish into their own slots while reader threads
# classify every slot; every value is synthetic. Starts no hypervisor, reads
# no MSR, firmware or system data, and prints no host value.
#
# Two programs are built with the same compiler and flags: the test, and a
# positive control whose launch_rendezvous.c loads the head seal first and
# the tail seal last (mutant S3, the slowest ordering mutant to catch in the
# mutation runs of docs/18 section 25.4). The control runs first, with a
# fifth of the minimum epochs, then the test, with the same arguments
# otherwise. The evidence is statistical. The last line is the verdict:
#   0 PASS: the test passed, and the control was caught within its epochs;
#   1 FAIL: the test found a broken invariant or a refused publish, or
#     ended in an unexpected way (a crash);
#   2 setup error: bad arguments, a build that failed, a control edit that
#     no longer applies, a built program that does not run, a run that
#     could not start, or a control that ended in an unexpected way;
#   3 INCONCLUSIVE: the control was not caught within its epochs, or the
#     test did not reach its minimum epochs or torn reads before the cap;
#   129, 130, 131, 137 or 143 INTERRUPTED: a signal (HUP, INT, QUIT, KILL
#     or TERM) stopped the script or a run; there is no verdict.
# Arguments, at most five, each a decimal number without a leading zero:
# writers, extra readers, minimum epochs, minimum torn reads, cap seconds;
# defaults 4, 7, 5000000, 1000 and 120 (as in the test). The default needs
# 12 otherwise idle logical processors: every thread spins, and a busy host
# ends INCONCLUSIVE. CC picks the compiler (default clang);
# LAPISID_STRESS_OPT the optimization: -O2 (default), -O1 or -O3. GCC 13
# refuses -Os, on a false positive warning in another source.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
CC=${CC:-clang}
OPT=${LAPISID_STRESS_OPT:--O2}

setup_error() {
    echo "[ERROR] test-stress: $1"
    exit 2
}

[ $# -le 5 ] || setup_error "usage: tools/test-stress.sh [writers [readers [min_epochs [min_torn [cap_seconds]]]]]"
for argument do
    case $argument in
        ''|*[!0-9]*|0?*|???????????*)
            setup_error "each argument is a decimal number of at most 10 digits, without a leading zero" ;;
    esac
done
WRITERS=${1:-4}
READERS=${2:-7}
MIN_EPOCHS=${3:-5000000}
MIN_TORN=${4:-1000}
CAP_SECONDS=${5:-120}
CONTROL_EPOCHS=$((MIN_EPOCHS / 5))
[ "$CONTROL_EPOCHS" -ge 1 ] || CONTROL_EPOCHS=1
if [ "$CONTROL_EPOCHS" -eq 1 ]; then CONTROL_SPAN="1 epoch"; else CONTROL_SPAN="$CONTROL_EPOCHS epochs"; fi

# -pthread is a link flag; the test picks its thread API by _WIN32.
case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*) THREADS= ;;
    *) THREADS=-pthread ;;
esac
BUILD_DIR=$(mktemp -d "${TMPDIR:-/tmp}/lapisid-stress.XXXXXX") ||
    setup_error "cannot make a build folder"
# HUP, INT, QUIT and TERM stop the running test program at once with
# SIGKILL, wait for it, remove the build folder and end the script by the
# same signal, so that a calling shell or loop sees the interrupt; exit 128
# plus the signal number is the fallback. SIGKILL, because under MSYS (Git
# Bash) a native Windows program gets SIGINT as a Ctrl+C event, which it
# ignores when it has no controlling terminal or runs in a background job,
# and after that it ignores SIGTERM too. A signal sent to the script alone
# during a build waits for the compiler: the shell runs a trap only when
# its foreground command ends.
CHILD=
stop() {
    trap '' HUP INT QUIT TERM
    if [ -n "$CHILD" ]; then
        kill -s KILL "$CHILD" 2>/dev/null || :
        wait "$CHILD" 2>/dev/null || :
    fi
    rm -rf "$BUILD_DIR"
    trap - EXIT HUP INT QUIT TERM
    kill -s "$1" $$
    exit "$2"
}
trap 'rm -rf "$BUILD_DIR"' EXIT
trap 'stop HUP 129' HUP
trap 'stop INT 130' INT
trap 'stop QUIT 131' QUIT
trap 'stop TERM 143' TERM

# Runs "$@" in the background and waits for it, so that a signal reaches
# the trap without waiting for the program; its exit status goes to STATUS.
run() {
    "$@" &
    CHILD=$!
    STATUS=0
    wait "$CHILD" || STATUS=$?
    CHILD=
}

# $1 the program, $2 the launch_rendezvous.c to build it with. The other
# sources are those of tools/test-native.sh; keep the lists in step.
build() {
    "$CC" -std=c11 -Wall -Wextra -Werror -Wconversion -Wpedantic \
        -Wmissing-prototypes $OPT -I"$ROOT/src/vmm/svm" \
        "$ROOT/tests/stress/test_launch_seqlock.c" \
        "$2" \
        "$ROOT/src/vmm/core/vmm_core.c" \
        "$ROOT/src/vmm/core/lp_state.c" \
        "$ROOT/src/vmm/vmx/vmx_backend.c" \
        "$ROOT/src/vmm/svm/svm_backend.c" \
        "$ROOT/src/vmm/svm/svm_capability.c" \
        "$ROOT/src/vmm/svm/vmcb.c" \
        "$ROOT/src/vmm/svm/permission_maps.c" \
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
        -o "$1" $THREADS
}

# The control's edit swaps the two seal loads of slot_read, each of which
# must occur exactly once. A trailing CR (a CRLF checkout) is accepted;
# sed may drop it, which the compiler does not mind.
SOURCE=$ROOT/src/vmm/svm/launch_rendezvous.c
CONTROL_SOURCE=$BUILD_DIR/control/launch_rendezvous.c
TAIL_LOAD='^    tail = load64(&slot->seal_tail);[[:space:]]*$'
HEAD_LOAD='^    head = load64(&slot->seal_head);[[:space:]]*$'
lines_of() {
    grep -n -- "$1" "$2" | cut -d: -f1
}
NO_EDIT="the control edit (S3) no longer applies to src/vmm/svm/launch_rendezvous.c"
TAIL_AT=$(lines_of "$TAIL_LOAD" "$SOURCE")
HEAD_AT=$(lines_of "$HEAD_LOAD" "$SOURCE")
case "$TAIL_AT:$HEAD_AT" in
    *[!0-9:]*|:*|*:) setup_error "$NO_EDIT" ;;
esac
mkdir "$BUILD_DIR/control" || setup_error "cannot make a build folder"
sed -e 's/^    tail = load64(&slot->seal_tail);\([[:space:]]*\)$/@LAPISID-S3@\1/' \
    -e 's/^    head = load64(&slot->seal_head);\([[:space:]]*\)$/    tail = load64(\&slot->seal_tail);\1/' \
    -e 's/^@LAPISID-S3@\([[:space:]]*\)$/    head = load64(\&slot->seal_head);\1/' \
    "$SOURCE" > "$CONTROL_SOURCE" || setup_error "$NO_EDIT"
[ "$(lines_of "$HEAD_LOAD" "$CONTROL_SOURCE")" = "$TAIL_AT" ] &&
    [ "$(lines_of "$TAIL_LOAD" "$CONTROL_SOURCE")" = "$HEAD_AT" ] &&
    [ "$(wc -l < "$CONTROL_SOURCE")" = "$(wc -l < "$SOURCE")" ] ||
    setup_error "$NO_EDIT"

echo "build: $CC $OPT"
build "$BUILD_DIR/test_launch_seqlock" "$SOURCE" ||
    setup_error "the test did not build"
build "$BUILD_DIR/control/test_launch_seqlock" "$CONTROL_SOURCE" ||
    setup_error "the control did not build"

# A built program that cannot run at all (a wrong format, a missing DLL, a
# folder that does not allow running programs) is a setup error, not a
# FAIL: before the runs, each must refuse a writer count of 0 with exit 2.
for PROGRAM in "$BUILD_DIR/test_launch_seqlock" "$BUILD_DIR/control/test_launch_seqlock"; do
    SMOKE=0
    "$PROGRAM" 0 > /dev/null 2>&1 || SMOKE=$?
    [ "$SMOKE" -eq 2 ] || setup_error "a built program does not run (exit $SMOKE)"
done

echo "control: S3 (head seal loaded first, tail seal last), at most $CONTROL_SPAN"
run "$BUILD_DIR/control/test_launch_seqlock" "$WRITERS" "$READERS" \
    "$CONTROL_EPOCHS" "$MIN_TORN" "$CAP_SECONDS" > "$BUILD_DIR/control.out" 2>&1
CONTROL=$STATUS
sed 's/^/control: /' "$BUILD_DIR/control.out"
run "$BUILD_DIR/test_launch_seqlock" "$WRITERS" "$READERS" "$MIN_EPOCHS" \
    "$MIN_TORN" "$CAP_SECONDS"
TEST=$STATUS

# The epoch at which the control was caught, from its failure line.
CAUGHT_AT=
if [ "$CONTROL" -eq 1 ]; then
    CAUGHT_AT=$(sed -n 's/^\[FAIL\] .*(LP [0-9]*, epoch \([0-9]*\), .*/\1/p' \
        "$BUILD_DIR/control.out")
fi
# A status of 128 plus HUP, INT, QUIT, KILL or TERM: a signal stopped the
# run. Under MSYS a native program that got SIGINT also reports 130 when it
# ran to its end, so its own verdict is unknown.
signaled() {
    case $1 in
        129|130|131|137|143) return 0 ;;
    esac
    return 1
}
if [ "$TEST" -eq 1 ]; then
    echo "[FAIL] test-stress: the test found a defect (the lines above)"
    exit 1
elif signaled "$TEST" || signaled "$CONTROL"; then
    if signaled "$TEST"; then STOPPED=$TEST; else STOPPED=$CONTROL; fi
    echo "[INTERRUPTED] test-stress: a signal stopped a run (exit $STOPPED); there is no verdict"
    exit "$STOPPED"
elif [ "$TEST" -eq 2 ] || [ "$CONTROL" -eq 2 ]; then
    setup_error "a run could not start (the lines above)"
elif [ "$TEST" -gt 3 ]; then
    echo "[FAIL] test-stress: the test ended with exit $TEST"
    exit 1
elif [ "$CONTROL" -gt 3 ]; then
    setup_error "the control ended with exit $CONTROL"
elif [ "$CONTROL" -eq 1 ] && case $CAUGHT_AT in ''|*[!0-9]*) true ;; *) false ;; esac; then
    setup_error "the control's failure line has no epoch"
elif [ "$CONTROL" -ne 1 ] || [ "$CAUGHT_AT" -gt "$CONTROL_EPOCHS" ]; then
    echo "[INCONCLUSIVE] test-stress: the control (S3) was not caught within $CONTROL_SPAN; run again on an idle host, or raise the minimum epochs"
    exit 3
elif [ "$TEST" -eq 3 ]; then
    echo "[INCONCLUSIVE] test-stress: the test did not reach its minimum epochs or its minimum torn reads before the cap; run again on an idle host"
    exit 3
fi
echo "[PASS] test-stress: the test passed, and the control (S3) was caught at epoch $CAUGHT_AT of at most $CONTROL_EPOCHS"
