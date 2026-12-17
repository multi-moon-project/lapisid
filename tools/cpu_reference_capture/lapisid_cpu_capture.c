/*
 * LapisID CPU reference capture: owner-run, Windows user mode, read-only.
 *
 * Runs CPUID on every active logical processor (LP) and writes the raw
 * results as JSON for tools/lapisid_lab_reference.py, which builds, signs
 * and verifies the reference bundle (docs/16 section 3). Only CPUID is
 * executed: no MSR, driver, registry or firmware access.
 *
 * That tool starts the program with a fresh run token (32 lowercase hex
 * digits) in LAPISID_CAPTURE_RUN and reads standard output over a pipe
 * without printing it. The token is echoed in the output, so the tool
 * accepts only the capture of its own run. Without a well-formed token, or
 * with standard output anything but a pipe, the program refuses before any
 * CPUID is executed, so a run started by accident prints no register value.
 * The token is not proof that the tool started the program: a caller that
 * sets the variable itself and reads the pipe gets the capture. Agents
 * never set it and never run this program's real build (CLAUDE.md). An
 * error is one "[FAIL]" line on standard error that names no register
 * value.
 *
 * Per LP, subleaf 0: leaves 0, 1, 80000000h and 80000008h, then the 256
 * interface leaves 40000000h..400000FFh in order. Only processor group 0
 * is supported, and the process must be allowed on every active LP. A
 * platform with more than one group, or a process affinity narrower than
 * the system's, is refused rather than captured in part: a reference that
 * misses LPs would pass the same capture (docs/18 section 12.4).
 *
 * LAPISID_CAPTURE_FAKE builds the host-side test variant: a synthetic
 * four-LP processor stands in for CPUID and the affinity calls, and nothing
 * of the host is read. In that build only, LAPISID_CAPTURE_FAKE_FAIL set to
 * output, numbers, pin or migrate makes the matching step fail
 * (tests/unit/test_lab_reference.py).
 */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#if defined(LAPISID_CAPTURE_FAKE)
#include <string.h>
#else
#include <windows.h>
#endif

#define CAPTURE_INTERFACE_BASE UINT32_C(0x40000000)
#define CAPTURE_INTERFACE_COUNT 256u
#define CAPTURE_MAX_LPS 64u
#define CAPTURE_PIN_TRIES 1000u
#define CAPTURE_RUN_LENGTH 32u

typedef struct {
    uint32_t eax;
    uint32_t ebx;
    uint32_t ecx;
    uint32_t edx;
} capture_regs;

static const uint32_t capture_fixed_leaves[4] = {
    UINT32_C(0x00000000), UINT32_C(0x00000001),
    UINT32_C(0x80000000), UINT32_C(0x80000008),
};

#if defined(LAPISID_CAPTURE_FAKE)

static uint32_t fake_lp;

static int fake_fails(const char *step)
{
    const char *fail = getenv("LAPISID_CAPTURE_FAKE_FAIL");
    return fail != NULL && strcmp(fail, step) == 0;
}

static int lp_numbers(uint32_t *numbers, uint32_t *count)
{
    uint32_t n;
    if (fake_fails("numbers"))
        return 0;
    for (n = 0; n < 4u; ++n)
        numbers[n] = n;
    *count = 4u;
    return 1;
}

/* "migrate": the thread is found off LP 2 after that LP's capture. */
static int lp_is_current(uint32_t number)
{
    if (number == 2u && fake_fails("migrate"))
        return 0;
    return fake_lp == number;
}

static int lp_pin(uint32_t number)
{
    if (fake_fails("pin"))
        return 0;
    fake_lp = number;
    return 1;
}

/* A synthetic AMD package of four LPs (SMT pairs, HTT set, NC 3,
 * ApicIdSize 2); the interface leaves read as zero. No host value. */
static void capture_cpuid(uint32_t leaf, uint32_t subleaf, capture_regs *out)
{
    (void)subleaf;
    out->eax = 0;
    out->ebx = 0;
    out->ecx = 0;
    out->edx = 0;
    if (leaf == UINT32_C(0x00000000)) {
        out->eax = UINT32_C(0x00000010);
        out->ebx = UINT32_C(0x68747541);
        out->ecx = UINT32_C(0x444d4163);
        out->edx = UINT32_C(0x69746e65);
    } else if (leaf == UINT32_C(0x00000001)) {
        out->eax = UINT32_C(0x00a20f12);
        out->ebx = (fake_lp << 24) | UINT32_C(0x00040800);
        out->ecx = UINT32_C(0x7ef8320b);
        out->edx = UINT32_C(0x178bfbff);
    } else if (leaf == UINT32_C(0x80000000)) {
        out->eax = UINT32_C(0x80000023);
        out->ebx = UINT32_C(0x68747541);
        out->ecx = UINT32_C(0x444d4163);
        out->edx = UINT32_C(0x69746e65);
    } else if (leaf == UINT32_C(0x80000008)) {
        out->eax = UINT32_C(0x00003030);
        out->ecx = UINT32_C(0x00002003);
    }
}

static int output_is_pipe(void)
{
    return !fake_fails("output");
}

#else

/* Every active LP of the one processor group, from the system affinity
 * mask; the process must be allowed on all of them. */
static int lp_numbers(uint32_t *numbers, uint32_t *count)
{
    DWORD_PTR process_mask = 0;
    DWORD_PTR system_mask = 0;
    uint32_t n;
    uint32_t found = 0;
    if (GetActiveProcessorGroupCount() != 1)
        return 0;
    if (!GetProcessAffinityMask(GetCurrentProcess(), &process_mask,
                                &system_mask) ||
        system_mask == 0 || process_mask != system_mask)
        return 0;
    for (n = 0; n < CAPTURE_MAX_LPS && n < (uint32_t)(sizeof(DWORD_PTR) * 8u);
         ++n) {
        if (((system_mask >> n) & 1u) != 0)
            numbers[found++] = n;
    }
    if (found == 0 || found != GetActiveProcessorCount(ALL_PROCESSOR_GROUPS))
        return 0;
    *count = found;
    return 1;
}

static int lp_is_current(uint32_t number)
{
    PROCESSOR_NUMBER current;
    GetCurrentProcessorNumberEx(&current);
    return current.Group == 0 && current.Number == number;
}

/* A one-LP thread affinity can run only on that LP, so once the thread is
 * seen there every later CPUID executes there too. */
static int lp_pin(uint32_t number)
{
    uint32_t tries;
    if (SetThreadAffinityMask(GetCurrentThread(), (DWORD_PTR)1 << number) ==
        0)
        return 0;
    for (tries = 0; tries < CAPTURE_PIN_TRIES; ++tries) {
        if (lp_is_current(number))
            return 1;
        Sleep(0);
    }
    return 0;
}

static void capture_cpuid(uint32_t leaf, uint32_t subleaf, capture_regs *out)
{
    uint32_t a;
    uint32_t b;
    uint32_t c;
    uint32_t d;
    __asm__ __volatile__("cpuid"
                         : "=a"(a), "=b"(b), "=c"(c), "=d"(d)
                         : "a"(leaf), "c"(subleaf));
    out->eax = a;
    out->ebx = b;
    out->ecx = c;
    out->edx = d;
}

/* Only a pipe is accepted; a console, a file, the NUL device and an unknown
 * or missing handle are refused. */
static int output_is_pipe(void)
{
    HANDLE handle = GetStdHandle(STD_OUTPUT_HANDLE);
    if (handle == INVALID_HANDLE_VALUE || handle == NULL)
        return 0;
    return GetFileType(handle) == FILE_TYPE_PIPE;
}

#endif

/* The run token from tools/lapisid_lab_reference.py: exactly 32 lowercase
 * hex digits, or NULL. */
static const char *capture_run_token(void)
{
    const char *token = getenv("LAPISID_CAPTURE_RUN");
    size_t n;
    if (token == NULL)
        return NULL;
    for (n = 0; token[n] != '\0'; ++n) {
        const char c = token[n];
        if (n == CAPTURE_RUN_LENGTH ||
            !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
            return NULL;
    }
    return n == CAPTURE_RUN_LENGTH ? token : NULL;
}

static int capture_fail(const char *reason)
{
    fprintf(stderr, "[FAIL] %s\n", reason);
    return 2;
}

static void print_leaf(uint32_t leaf, const capture_regs *regs, int first)
{
    printf("%s[%lu,0,%lu,%lu,%lu,%lu]", first ? "" : ",", (unsigned long)leaf,
           (unsigned long)regs->eax, (unsigned long)regs->ebx,
           (unsigned long)regs->ecx, (unsigned long)regs->edx);
}

int main(void)
{
    uint32_t numbers[CAPTURE_MAX_LPS];
    uint32_t count = 0;
    uint32_t i;
    uint32_t k;
    capture_regs regs;
    const char *run = capture_run_token();
    if (run == NULL)
        return capture_fail("started without the run token of "
                            "tools/lapisid_lab_reference.py; run that tool, "
                            "which reads this program's output without "
                            "printing it");
    if (!output_is_pipe())
        return capture_fail("standard output is not a pipe; run "
                            "tools/lapisid_lab_reference.py, which reads "
                            "this program's output without printing it");
    if (!lp_numbers(numbers, &count))
        return capture_fail("not every active logical processor can be "
                            "reached (one processor group and the full "
                            "process affinity are required)");
    printf("{\"format\":\"lapisid-cpu-capture-v1\",\"run\":\"%s\","
           "\"logical_processors\":[",
           run);
    for (i = 0; i < count; ++i) {
        if (!lp_pin(numbers[i]))
            return capture_fail("could not run on a logical processor");
        printf("%s{\"number\":%lu,\"leaves\":[", i == 0 ? "" : ",",
               (unsigned long)numbers[i]);
        for (k = 0; k < 4u; ++k) {
            capture_cpuid(capture_fixed_leaves[k], 0, &regs);
            print_leaf(capture_fixed_leaves[k], &regs, k == 0);
        }
        for (k = 0; k < CAPTURE_INTERFACE_COUNT; ++k) {
            capture_cpuid(CAPTURE_INTERFACE_BASE + k, 0, &regs);
            print_leaf(CAPTURE_INTERFACE_BASE + k, &regs, 0);
        }
        if (!lp_is_current(numbers[i]))
            return capture_fail("the thread left its logical processor "
                                "during the capture");
        printf("]}");
    }
    printf("]}\n");
    if (fflush(stdout) != 0 || ferror(stdout))
        return capture_fail("could not write the capture");
    return 0;
}
