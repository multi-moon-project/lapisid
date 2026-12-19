/* Test-only driver for tests/unit/test_firmware_identity.py (docs/18
 * section 27): reads a corpus of synthetic SMBIOS structure tables, one per
 * line, "<table hex or -> OK <digest hex>" or "<table hex or -> ERR
 * <message>", the outcome the Python reference
 * (tools/lapisid_lab_reference.py smbios_type0_strings and firmware_digest)
 * gives, and checks that lapisid_firmware_identity_check gives the same:
 * OK with that digest and DIGEST with one bit of it flipped, or
 * AUDIT_REQUIRED with the reason of that message. Each table is put behind
 * a well-formed 32-bit entry point and checked in two places: ending right
 * before a guard page that cannot be read, and starting right after one. A
 * read of a guard page ends the driver with a [FAIL] line, not a crash.
 * "--guard-control after|before" reads the guard byte after or before a
 * table's place on purpose, to show that the guard catches it. Prints one
 * [PASS] or [FAIL] line, and no table bytes. */
#define _CRT_SECURE_NO_WARNINGS 1
#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN 1
#include <windows.h>
#else
#define _DEFAULT_SOURCE 1  /* MAP_ANONYMOUS and sigaction under glibc */
#define _DARWIN_C_SOURCE 1 /* MAP_ANON under macOS */
#include <signal.h>
#include <sys/mman.h>
#include <unistd.h>
#if !defined(MAP_ANONYMOUS)
#define MAP_ANONYMOUS MAP_ANON
#endif
#endif
#include <stdio.h>
#include <string.h>

#include "../../src/firmware/smbios/firmware_identity.h"

/* Bit 31 set, where firmware that allocates from the top of the low 4 GiB
 * puts the table: the DWORD is zero-extended (review FR-I1). */
#define DRIVER_ADDRESS UINT32_C(0xda5f3000)
/* The room holds the longest table a WORD can name (FFFFh bytes). A guard
 * of 64 KiB is a whole number of pages for 4, 16 and 64 KiB pages. */
#define TABLE_ROOM 0x10000u
#define GUARD_SIZE 0x10000u

/* guard | room | guard, from guards_set_up. */
static uint8_t *region;
static uint8_t bytes[TABLE_ROOM];
static char line[0x30000];
static volatile unsigned long current_case;

static const struct {
    const char *message;
    lapisid_firmware_identity_reason reason;
} reasons[] = {
    {"SMBIOS: truncated structure header",
     LAPISID_FIRMWARE_ID_HEADER_TRUNCATED},
    {"SMBIOS: structure length out of range",
     LAPISID_FIRMWARE_ID_STRUCTURE_LENGTH},
    {"SMBIOS: structure without its string-set terminator",
     LAPISID_FIRMWARE_ID_STRINGS_UNTERMINATED},
    {"SMBIOS: empty string in a string set",
     LAPISID_FIRMWARE_ID_STRING_EMPTY},
    {"SMBIOS: more than one type 0 structure",
     LAPISID_FIRMWARE_ID_TYPE0_REPEATED},
    {"SMBIOS: type 0 structure too short",
     LAPISID_FIRMWARE_ID_TYPE0_LENGTH},
    {"SMBIOS: a type 0 string is missing",
     LAPISID_FIRMWARE_ID_TYPE0_STRING_MISSING},
    {"SMBIOS: a type 0 string number is past the string set",
     LAPISID_FIRMWARE_ID_TYPE0_STRING_NUMBER},
    {"SMBIOS: no type 0 structure", LAPISID_FIRMWARE_ID_TYPE0_MISSING}
};

/* Writes "[FAIL] case <n>: <what>" and ends the process with status 1.
 * Runs inside the fault handler, so it formats by hand and calls only the
 * operating system. */
static void fault_exit(const char *what)
{
    char text[128];
    char digits[24];
    size_t length = 0;
    size_t count = 0;
    unsigned long value = current_case;
    const char *part;
    for (part = "[FAIL] case "; *part != '\0'; ++part)
        text[length++] = *part;
    do {
        digits[count++] = (char)('0' + (int)(value % 10u));
        value /= 10u;
    } while (value != 0);
    while (count > 0)
        text[length++] = digits[--count];
    text[length++] = ':';
    text[length++] = ' ';
    for (part = what; *part != '\0' && length < sizeof(text) - 1u; ++part)
        text[length++] = *part;
    text[length++] = '\n';
#if defined(_WIN32)
    {
        DWORD written;
        (void)WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), text, (DWORD)length, &written, NULL);
        (void)TerminateProcess(GetCurrentProcess(), 1);
    }
#else
    {
        const ssize_t written = write(STDOUT_FILENO, text, length);
        (void)written;
        _exit(1);
    }
#endif
}

/* What a faulting address says about the read that caused it. */
static const char *fault_kind(uintptr_t address)
{
    const uintptr_t base = (uintptr_t)region;
    if (address >= base && address - base < GUARD_SIZE)
        return "read before the table";
    if (address >= base + GUARD_SIZE + TABLE_ROOM &&
        address - (base + GUARD_SIZE + TABLE_ROOM) < GUARD_SIZE)
        return "read after the table";
    return NULL;
}

#if defined(_WIN32)
static LONG WINAPI on_exception(EXCEPTION_POINTERS *info)
{
    const EXCEPTION_RECORD *record = info->ExceptionRecord;
    if (record->ExceptionCode == EXCEPTION_ACCESS_VIOLATION && record->NumberParameters >= 2u) {
        const char *kind = fault_kind((uintptr_t)record->ExceptionInformation[1]);
        if (kind != NULL)
            fault_exit(kind);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
#else
static void on_signal(int number, siginfo_t *info, void *context)
{
    const char *kind = fault_kind((uintptr_t)info->si_addr);
    (void)number;
    (void)context;
    fault_exit(kind != NULL ? kind : "memory fault outside the guard pages");
}
#endif

/* Maps the region, makes both guards unreadable and installs the handler
 * that turns a read of a guard into a [FAIL] line. 1 on success. */
static int guards_set_up(void)
{
    const size_t total = 2u * (size_t)GUARD_SIZE + TABLE_ROOM;
#if defined(_WIN32)
    DWORD old;
    /* No error dialog if something other than a guard read crashes. */
    (void)SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
    region = (uint8_t *)VirtualAlloc(NULL, total, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    return region != NULL &&
           VirtualProtect(region, GUARD_SIZE, PAGE_NOACCESS, &old) != 0 &&
           VirtualProtect(region + GUARD_SIZE + TABLE_ROOM, GUARD_SIZE, PAGE_NOACCESS, &old) != 0 &&
           AddVectoredExceptionHandler(1, on_exception) != NULL;
#else
    struct sigaction action;
    void *mapped = mmap(NULL, total, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mapped == MAP_FAILED)
        return 0;
    region = (uint8_t *)mapped;
    memset(&action, 0, sizeof(action));
    action.sa_sigaction = on_signal;
    action.sa_flags = SA_SIGINFO;
    sigemptyset(&action.sa_mask);
    return mprotect(region, GUARD_SIZE, PROT_NONE) == 0 &&
           mprotect(region + GUARD_SIZE + TABLE_ROOM, GUARD_SIZE, PROT_NONE) == 0 &&
           sigaction(SIGSEGV, &action, NULL) == 0 && sigaction(SIGBUS, &action, NULL) == 0;
#endif
}

static int nibble(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    return -1;
}

/* count hex digits at hex into out: the number of bytes, 0 for "-", or -1
 * for anything else. */
static long unhex(const char *hex, size_t count, uint8_t *out, size_t room)
{
    size_t i;
    if (count == 1 && hex[0] == '-')
        return 0;
    if (count % 2u != 0 || count / 2u > room)
        return -1;
    for (i = 0; i < count / 2u; ++i) {
        const int high = nibble(hex[2u * i]);
        const int low = nibble(hex[2u * i + 1u]);
        if (high < 0 || low < 0)
            return -1;
        out[i] = (uint8_t)(high << 4 | low);
    }
    return (long)(count / 2u);
}

/* An SMBIOS 3.4 entry point (DSP0134 Table 1) naming length bytes of
 * table at DRIVER_ADDRESS, with both checksums good. */
static void snapshot_for(lapisid_smbios_snapshot *snapshot, const uint8_t *table, uint32_t length)
{
    uint8_t sum = 0;
    unsigned i;
    memset(snapshot, 0, sizeof(*snapshot));
    memcpy(snapshot->entry_point, "_SM_", 4);
    snapshot->entry_point[0x05] = 0x1f;
    snapshot->entry_point[0x06] = 3;
    snapshot->entry_point[0x07] = 4;
    memcpy(snapshot->entry_point + 0x10, "_DMI_", 5);
    snapshot->entry_point[0x16] = (uint8_t)length;
    snapshot->entry_point[0x17] = (uint8_t)(length >> 8);
    for (i = 0; i < 4u; ++i)
        snapshot->entry_point[0x18 + i] = (uint8_t)(DRIVER_ADDRESS >> (8u * i));
    snapshot->entry_point[0x1e] = 0x34;
    for (i = 0x10; i < 0x1fu; ++i)
        sum = (uint8_t)(sum + snapshot->entry_point[i]);
    snapshot->entry_point[0x15] = (uint8_t)(0u - sum);
    sum = 0;
    for (i = 0; i < 0x1fu; ++i)
        sum = (uint8_t)(sum + snapshot->entry_point[i]);
    snapshot->entry_point[0x04] = (uint8_t)(0u - sum);
    snapshot->table = table;
    snapshot->table_physical_address = DRIVER_ADDRESS;
    snapshot->table_length = length;
}

static int fail(unsigned long number, const char *what)
{
    printf("[FAIL] case %lu: %s\n", number, what);
    return 1;
}

/* The table's two places: ending right before the upper guard, and
 * starting right after the lower one. */
static uint8_t *place_of(unsigned placement, size_t length)
{
    return placement == 0 ? region + GUARD_SIZE + TABLE_ROOM - length : region + GUARD_SIZE;
}

static int guard_control(const char *side)
{
    const volatile uint8_t *probe;
    uint8_t value;
    if (strcmp(side, "after") == 0)
        probe = place_of(0, 0);
    else if (strcmp(side, "before") == 0)
        probe = place_of(1, 0) - 1;
    else {
        printf("[FAIL] usage: firmware_identity_driver --guard-control after|before\n");
        return 2;
    }
    current_case = 0;
    value = *probe;
    printf("[FAIL] guard control: the read %s the table did not fault (%u)\n", side, (unsigned)value);
    return 2;
}

int main(int argc, char **argv)
{
    FILE *corpus;
    unsigned long cases = 0;
    unsigned long ok = 0;
    unsigned long refused = 0;
    if (!guards_set_up()) {
        printf("[FAIL] the guard pages could not be set up\n");
        return 2;
    }
    if (argc == 3 && strcmp(argv[1], "--guard-control") == 0)
        return guard_control(argv[2]);
    if (argc != 2 || (corpus = fopen(argv[1], "r")) == NULL) {
        printf("[FAIL] usage: firmware_identity_driver CORPUS\n");
        return 2;
    }
    while (fgets(line, sizeof(line), corpus) != NULL) {
        lapisid_smbios_snapshot snapshot;
        lapisid_firmware_identity_report report;
        uint8_t expected[LAPISID_SHA256_DIGEST_SIZE];
        uint8_t changed[LAPISID_SHA256_DIGEST_SIZE];
        char *space = strchr(line, ' ');
        const char *outcome;
        size_t n = strlen(line);
        long length;
        size_t i;
        unsigned placement;
        int is_ok;
        current_case = ++cases;
        if (n == 0 || line[n - 1] != '\n')
            return fail(cases, "line without its newline");
        line[--n] = '\0';
        if (space == NULL)
            return fail(cases, "line without a table");
        length = unhex(line, (size_t)(space - line), bytes, sizeof(bytes));
        if (length < 0)
            return fail(cases, "table is not hex");
        outcome = space + 1;
        memset(expected, 0, sizeof(expected));
        is_ok = strncmp(outcome, "OK ", 3) == 0;
        i = 0;
        if (is_ok) {
            if (strlen(outcome + 3) != 64u ||
                unhex(outcome + 3, 64, expected, sizeof(expected)) != 32)
                return fail(cases, "digest is not 64 hex digits");
            memcpy(changed, expected, sizeof(changed));
            changed[cases % 32u] = (uint8_t)(changed[cases % 32u] ^ (1u << (cases % 8u)));
        } else {
            if (strncmp(outcome, "ERR ", 4) != 0)
                return fail(cases, "outcome is neither OK nor ERR");
            for (i = 0; i < sizeof(reasons) / sizeof(reasons[0]); ++i) {
                if (strcmp(outcome + 4, reasons[i].message) == 0)
                    break;
            }
            if (i == sizeof(reasons) / sizeof(reasons[0]))
                return fail(cases, "a Python message without a C reason");
        }
        for (placement = 0; placement < 2u; ++placement) {
            uint8_t *place = place_of(placement, (size_t)length);
            memcpy(place, bytes, (size_t)length);
            snapshot_for(&snapshot, place, (uint32_t)length);
            if (is_ok) {
                if (lapisid_firmware_identity_check(&snapshot, expected, &report) !=
                        LAPISID_STATUS_OK ||
                    report.reason != LAPISID_FIRMWARE_ID_OK ||
                    report.offset != LAPISID_FIRMWARE_ID_OFFSET_NONE)
                    return fail(cases, "Python gives OK, C does not");
                if (lapisid_firmware_identity_check(&snapshot, changed, &report) !=
                        LAPISID_STATUS_AUDIT_REQUIRED ||
                    report.reason != LAPISID_FIRMWARE_ID_DIGEST)
                    return fail(cases, "a changed digest is not DIGEST");
            } else if (lapisid_firmware_identity_check(&snapshot, expected, &report) !=
                           LAPISID_STATUS_AUDIT_REQUIRED ||
                       report.reason != reasons[i].reason) {
                return fail(cases, "C refuses with another reason, or not at all");
            }
        }
        if (is_ok)
            ++ok;
        else
            ++refused;
    }
    if (ferror(corpus) != 0) {
        fclose(corpus);
        return fail(cases, "the corpus could not be read");
    }
    fclose(corpus);
    printf("[PASS] %lu cases: %lu OK, %lu refused alike\n", cases, ok, refused);
    return 0;
}
