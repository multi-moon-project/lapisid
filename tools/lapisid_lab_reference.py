#!/usr/bin/env python3
"""Create the lab CPU reference bundle, format v2, on the owner's PC.

Owner-run only (docs/16 section 3); an agent never runs it on a host. Steps:

1. Build the read-only CPUID collector (tools/cpu_reference_capture/
   lapisid_cpu_capture.c) with clang in a new temporary folder and run it
   there with a fresh run token. It executes CPUID on every active logical
   processor (LP) and hands the raw results, with the token, over a pipe.
2. Read the microcode revision of every LP from the Windows registry
   (HKLM\\HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\N, values "Update
   Revision" and "Previous Update Revision") and the BIOS identity from
   SMBIOS type 0 (GetSystemFirmwareTable 'RSMB'). Nothing is written to the
   platform, and no MSR or driver is used.
3. Build the v2 payload. Every LP must report the same values outside the
   per-LP fields, no LP may report a hypervisor, and the LP topology rules
   of the SVM gate must hold (lapisid_reference_profiles.py).
4. Create the signing key if it does not exist yet (32 random bytes as hex,
   never printed), sign, and verify the bundle in memory and again from
   disk before it gets its name.

The output names only steps, counts and file names. No register value,
microcode revision, BIOS string, digest or key is printed. Every file goes
to a new temporary name first and is renamed only when complete (the
bundle only once verified), without replacing anything: ref-signing.hex
and ref-profile.json never exist partly written.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import subprocess
import sys
import tempfile
import time
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

from lapisid_profiles import ProfileError, configure_console, json_text
from lapisid_reference_profiles import (
    INTERFACE_LEAF_BASE, INTERFACE_LEAF_COUNT, ReferenceProfileError,
    build_signed_bundle, load_reference_key, validate_reference_payload,
    verify_reference_bundle, verify_reference_file,
)

ROOT = TOOLS_DIR.parent
COLLECTOR_SOURCE = TOOLS_DIR / "cpu_reference_capture" / "lapisid_cpu_capture.c"
COLLECTOR_FLAGS = ("-std=c11", "-O1", "-Wall", "-Wextra", "-Werror", "-Wconversion", "-Wpedantic")
COLLECTOR_TIMEOUT = 120
CAPTURE_FORMAT = "lapisid-cpu-capture-v1"
# The collector runs only with a run token in this environment variable and
# echoes it in its output: 16 random bytes as 32 lowercase hex digits
# (CAPTURE_RUN_LENGTH in the collector).
RUN_TOKEN_ENV = "LAPISID_CAPTURE_RUN"
RUN_TOKEN_BYTES = 16
FIXED_LEAVES = (0x00000000, 0x00000001, 0x80000000, 0x80000008)
INTERFACE_LEAVES = tuple(range(INTERFACE_LEAF_BASE, INTERFACE_LEAF_BASE + INTERFACE_LEAF_COUNT))
CAPTURE_LEAVES = FIXED_LEAVES + INTERFACE_LEAVES
# CAPTURE_MAX_LPS in the collector: one processor group.
CAPTURE_MAX_LPS = 64
DEFAULT_KEY_ID = "lab-ref-signer-v1"
DEFAULT_PROFILE_ID = "lab-reference-svm"
BUNDLE_NAME = "ref-profile.json"
KEY_NAME = "ref-signing.hex"
# firmware_sha256 of a host-private reference (docs/16 section 1).
FIRMWARE_DOMAIN = b"LAPISID-FIRMWARE-SMBIOS0-V1\x00"
# GetSystemFirmwareTable provider 'RSMB': the raw SMBIOS table.
SMBIOS_PROVIDER_RSMB = 0x52534D42
SMBIOS_TYPE0_MIN_LENGTH = 0x12
CENTRAL_PROCESSOR_KEY = r"HARDWARE\DESCRIPTION\System\CentralProcessor"
# Windows refuses to rename or delete a file that another process holds
# open without FILE_SHARE_DELETE (a backup, indexer or antivirus reader);
# such a hold usually ends within a second, so both are retried that long.
FILE_RETRIES = 10
FILE_RETRY_PAUSE = 0.1
INTERRUPTED = "interrupted; ref-profile.json and ref-signing.hex are only ever created complete"
# Fn0000_0001 fields that differ per LP or with the OS state; the SVM gate
# masks the same ones (svm_capability.h, LAPISID_CPUID_LEAF1_*).
LEAF1_EBX_APIC_ID = 0xFF000000
LEAF1_ECX_OSXSAVE = 1 << 27
LEAF1_ECX_HYPERVISOR = 1 << 31
LEAF1_EDX_APIC = 1 << 9
LEAF1_MASK = (0xFFFFFFFF, 0xFFFFFFFF & ~LEAF1_EBX_APIC_ID,
              0xFFFFFFFF & ~(LEAF1_ECX_OSXSAVE | LEAF1_ECX_HYPERVISOR),
              0xFFFFFFFF & ~LEAF1_EDX_APIC)
FULL_MASK = (0xFFFFFFFF,) * 4
VENDOR_BACKENDS = {b"AuthenticAMD": "svm", b"GenuineIntel": "vmx"}
MICROCODE_NOTES = {
    "unchanged": "the firmware's microcode revision is the running one",
    "replaced": ("Windows loaded newer microcode; the bundle records the earlier revision "
                 "from the registry (Previous Update Revision) as the firmware's"),
    "no-previous": ("the registry has no Previous Update Revision; the bundle records "
                    "Update Revision as the firmware's revision"),
}


class LabReferenceError(ValueError):
    """The lab reference cannot be created from what this platform reported."""


def _u32(value):
    return type(value) is int and 0 <= value <= 0xFFFFFFFF


def _no_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise LabReferenceError("capture: duplicate JSON key")
        result[key] = value
    return result


def parse_capture(text, run_token):
    """[(number, {leaf: (eax, ebx, ecx, edx)})] from the collector's output,
    in ascending LP order. Anything but the exact shape is refused: the
    format name, this run's token, 1..64 LPs with distinct numbers, and per
    LP exactly the CAPTURE_LEAVES rows in order, subleaf 0, all uint32.
    Messages name leaves and LP numbers, never a register value."""
    if type(text) is not str:
        raise LabReferenceError("capture: no output")
    try:
        document = json.loads(text, object_pairs_hook=_no_duplicate_keys)
    except LabReferenceError:
        raise
    except RecursionError:
        raise LabReferenceError("capture: nested too deeply") from None
    except ValueError:
        # JSONDecodeError, or int() refusing a number longer than the
        # interpreter's digit limit: both are a [FAIL], never a traceback.
        raise LabReferenceError("capture: not valid JSON") from None
    if not isinstance(document, dict) or set(document) != {"format", "run", "logical_processors"}:
        raise LabReferenceError("capture: unexpected document shape")
    if document["format"] != CAPTURE_FORMAT:
        raise LabReferenceError("capture: unknown format")
    if type(document["run"]) is not str or document["run"] != run_token:
        raise LabReferenceError("capture: not the output of this run")
    entries = document["logical_processors"]
    if not isinstance(entries, list) or not 1 <= len(entries) <= CAPTURE_MAX_LPS:
        raise LabReferenceError(f"capture: expected 1..{CAPTURE_MAX_LPS} logical processors")
    processors = []
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict) or set(entry) != {"number", "leaves"}:
            raise LabReferenceError(f"capture: entry {index} has an unexpected shape")
        number = entry["number"]
        if type(number) is not int or not 0 <= number < CAPTURE_MAX_LPS:
            raise LabReferenceError(f"capture: entry {index} has a bad LP number")
        if processors and number <= processors[-1][0]:
            raise LabReferenceError("capture: LP numbers are not strictly ascending")
        rows = entry["leaves"]
        if not isinstance(rows, list) or len(rows) != len(CAPTURE_LEAVES):
            raise LabReferenceError(f"capture: LP {number} does not have exactly "
                                    f"{len(CAPTURE_LEAVES)} leaves")
        registers = {}
        for expected, row in zip(CAPTURE_LEAVES, rows):
            if (not isinstance(row, list) or len(row) != 6
                    or not all(_u32(value) for value in row)
                    or row[0] != expected or row[1] != 0):
                raise LabReferenceError(f"capture: LP {number} leaf 0x{expected:08x} is missing, "
                                        "out of order or malformed")
            registers[expected] = tuple(row[2:])
        processors.append((number, registers))
    return processors


def decode_update_revision(raw):
    """The revision in one Windows "Update Revision" value: eight bytes with
    the microcode revision in one little-endian doubleword and zero in the
    other. Both zero or both nonzero is refused rather than guessed."""
    if type(raw) is not bytes or len(raw) != 8:
        raise LabReferenceError("Update Revision: expected eight bytes")
    low = int.from_bytes(raw[:4], "little")
    high = int.from_bytes(raw[4:], "little")
    if (low == 0) == (high == 0):
        raise LabReferenceError("Update Revision: expected exactly one nonzero doubleword")
    return high or low


def firmware_microcode_revision(entries, logical_processor_count):
    """(revision, note) for the profile from [(Update Revision, Previous
    Update Revision or None)] per LP, as the registry lists them.

    LapisID launches before Windows, so the profile binds the revision the
    firmware loaded. Update Revision, the running revision, must be the same
    on every LP, and the registry must list exactly the captured LPs.

    Windows records the revision it found before its own update as Previous
    Update Revision. On SMT processors the threads of a core share one
    microcode engine, so a thread that Windows reaches after its sibling may
    already report the new revision there, or no value. An LP whose Previous
    value is absent (missing or zero) or equal to the running revision
    therefore names no earlier revision. If no LP names one, the firmware's
    revision is the running one. If exactly one earlier revision is named,
    it is the firmware's. Two different earlier revisions are refused. The
    launch gate compares the profile with the revision every LP reports
    before Windows starts, so a wrong inference fails closed there
    (docs/16 section 3)."""
    if len(entries) != logical_processor_count:
        raise LabReferenceError("Update Revision: the registry lists a different number of "
                                "processors than were captured")
    current = {decode_update_revision(value) for value, _ in entries}
    if len(current) != 1:
        raise LabReferenceError("Update Revision: the logical processors report different revisions")
    running = current.pop()
    previous = [None if value is None or value == bytes(8) else decode_update_revision(value)
                for _, value in entries]
    earlier = {value for value in previous if value is not None and value != running}
    if len(earlier) > 1:
        raise LabReferenceError("Previous Update Revision: the logical processors name more than "
                                "one earlier revision")
    if earlier:
        return earlier.pop(), "replaced"
    if all(value is None for value in previous):
        return running, "no-previous"
    return running, "unchanged"


def _smbios_string(strings, number):
    if number == 0:
        raise LabReferenceError("SMBIOS: a type 0 string is missing")
    if number > len(strings):
        raise LabReferenceError("SMBIOS: a type 0 string number is past the string set")
    return strings[number - 1]


def smbios_type0_strings(raw):
    """(Vendor, BIOS Version, BIOS Release Date) of the one SMBIOS type 0
    structure in a GetSystemFirmwareTable('RSMB') buffer: RawSMBIOSData, four
    version bytes, the little-endian table length and the table. Every
    offset is checked against the table. Refused: a table longer than the
    buffer, a truncated header or formatted area, a string set without its
    double NUL or with an empty string, no type 0 or more than one, a type 0
    shorter than 12h bytes, and a string number of 0 or past the set."""
    if type(raw) is not bytes or len(raw) < 8:
        raise LabReferenceError("SMBIOS: buffer too short")
    length = int.from_bytes(raw[4:8], "little")
    if length > len(raw) - 8:
        raise LabReferenceError("SMBIOS: table length exceeds the buffer")
    table = raw[8:8 + length]
    found = None
    offset = 0
    while offset < len(table):
        if len(table) - offset < 4:
            raise LabReferenceError("SMBIOS: truncated structure header")
        kind = table[offset]
        formatted = table[offset + 1]
        if formatted < 4 or formatted > len(table) - offset:
            raise LabReferenceError("SMBIOS: structure length out of range")
        end = table.find(b"\x00\x00", offset + formatted)
        if end < 0:
            raise LabReferenceError("SMBIOS: structure without its string-set terminator")
        blob = table[offset + formatted:end]
        strings = blob.split(b"\x00") if blob else []
        if any(not value for value in strings):
            raise LabReferenceError("SMBIOS: empty string in a string set")
        if kind == 0:
            if found is not None:
                raise LabReferenceError("SMBIOS: more than one type 0 structure")
            if formatted < SMBIOS_TYPE0_MIN_LENGTH:
                raise LabReferenceError("SMBIOS: type 0 structure too short")
            found = tuple(_smbios_string(strings, table[offset + field])
                          for field in (0x04, 0x05, 0x08))
        if kind == 127:
            break
        offset = end + 2
    if found is None:
        raise LabReferenceError("SMBIOS: no type 0 structure")
    return found


def firmware_digest(vendor, version, release_date):
    """firmware_sha256 of a host-private reference (docs/16 section 1):
    SHA-256 over FIRMWARE_DOMAIN and the SMBIOS type 0 Vendor, BIOS Version
    and BIOS Release Date strings, each as stored and followed by one NUL."""
    for value in (vendor, version, release_date):
        if type(value) is not bytes or not value or b"\x00" in value:
            raise LabReferenceError("firmware digest: each string must be non-empty bytes without NUL")
    return hashlib.sha256(FIRMWARE_DOMAIN + vendor + b"\x00" + version + b"\x00"
                          + release_date + b"\x00").hexdigest()


def _uniform(processors, leaf, mask=FULL_MASK):
    first_number, first = processors[0]
    expected = tuple(value & bits for value, bits in zip(first[leaf], mask))
    for number, registers in processors[1:]:
        if tuple(value & bits for value, bits in zip(registers[leaf], mask)) != expected:
            raise LabReferenceError(f"capture: leaf 0x{leaf:08x} differs between LP {first_number} "
                                    f"and LP {number}")
    return first[leaf]


def _registers(values):
    return dict(zip(("eax", "ebx", "ecx", "edx"), values))


def build_lab_payload(processors, microcode_revision, firmware_sha256,
                      profile_id=DEFAULT_PROFILE_ID):
    """The v2 payload of a native host-private reference from parse_capture's
    result. No LP may report a hypervisor (Fn0000_0001_ECX[31]); leaf 0,
    80000000h, 80000008h and the interface leaves must be identical on every
    LP, and leaf 1 outside LEAF1_MASK's per-LP bits; the initial APIC IDs
    must be distinct. capture.leaf1 is the lowest LP's. The topology is the
    number of LPs captured and Fn8000_0008_ECX. The result passes
    validate_reference_payload, the topology rules included."""
    if not processors:
        raise LabReferenceError("capture: no logical processor")
    for number, registers in processors:
        if registers[1][2] & LEAF1_ECX_HYPERVISOR:
            raise LabReferenceError(f"capture: LP {number} reports a hypervisor; "
                                    "the reference must be native")
    leaf0 = _uniform(processors, 0x00000000)
    vendor = b"".join(value.to_bytes(4, "little") for value in (leaf0[1], leaf0[3], leaf0[2]))
    backend = VENDOR_BACKENDS.get(vendor)
    if backend is None:
        raise LabReferenceError("capture: unsupported processor vendor")
    leaf1 = _uniform(processors, 0x00000001, LEAF1_MASK)
    apic_ids = [registers[1][1] >> 24 for _, registers in processors]
    if len(set(apic_ids)) != len(apic_ids):
        raise LabReferenceError("capture: two logical processors report the same initial APIC ID")
    if _uniform(processors, 0x80000000)[0] < 0x80000008:
        raise LabReferenceError("capture: the processor does not report Fn8000_0008")
    address = _uniform(processors, 0x80000008)
    for leaf in INTERFACE_LEAVES:
        _uniform(processors, leaf)
    first = processors[0][1]
    payload = {
        "model": {
            "profile_id": profile_id,
            "sensitivity": "host-private",
            "vendor_id": vendor.hex(),
            "signature": leaf1[0],
            "microcode_revision": microcode_revision,
            "backend": backend,
            "firmware_sha256": firmware_sha256,
        },
        "capture": {"leaf0": _registers(leaf0), "leaf1": _registers(leaf1)},
        "interface_responses": [{"leaf": leaf, "subleaf": 0, "result": _registers(first[leaf])}
                                for leaf in INTERFACE_LEAVES],
        "topology": {"logical_processor_count": len(processors), "address_leaf_ecx": address[2]},
    }
    validate_reference_payload(payload)
    return payload


def _retry(operation):
    """operation(), retried while Windows reports a sharing violation
    (PermissionError), FILE_RETRIES attempts in all."""
    for attempt in range(1, FILE_RETRIES + 1):
        try:
            return operation()
        except PermissionError:
            if attempt == FILE_RETRIES:
                raise
            time.sleep(FILE_RETRY_PAUSE)


def _link_then_unlink(source, target):
    """The rename off Windows: os.rename there replaces an existing target,
    a hard link refuses it (FileExistsError)."""
    os.link(source, target)
    os.unlink(source)


def _rename_new(source, target):
    """Give source the name target, which must not exist: nothing is ever
    replaced. On Windows os.rename refuses an existing target (MoveFileExW
    without MOVEFILE_REPLACE_EXISTING)."""
    try:
        if os.name == "nt":
            _retry(lambda: os.rename(source, target))
        else:
            _link_then_unlink(source, target)
    except FileExistsError:
        raise LabReferenceError(f"{Path(target).name} already exists; nothing was replaced") from None


def _discard(path):
    """Remove path if it is there; True once it is gone. Never raises: the
    caller is handling the error that matters."""
    try:
        _retry(lambda: path.unlink(missing_ok=True))
    except OSError:
        return False
    return True


def _write_new_file(path, text, encoding, check=None):
    """Create path with text, complete or not at all; path must not exist.

    The text is encoded first, so an encoding error creates nothing. It is
    written to a new file in the same folder whose name carries 128 random
    bits, check(temporary path) runs if given, and only then is the file
    renamed to path without replacing anything. On any failure, an
    interrupt included, the temporary file is removed by name, so even an
    interrupt that arrives while open() is creating it leaves nothing. If
    Windows still refuses the removal, the error keeps its own reason and
    gains a note that names the leftover, which never blocks a later run.
    A hard stop (closing the window, Ctrl+Break, power loss) can leave such
    a temporary file, but never a partial file under path."""
    path = Path(path)
    data = text.encode(encoding)
    temp = path.with_name(f".{path.name}.{os.urandom(16).hex()}.tmp")
    try:
        with temp.open("xb") as stream:
            stream.write(data)
        if check is not None:
            check(temp)
        _rename_new(temp, path)
    except BaseException as exc:
        if not _discard(temp):
            exc.add_note(f"the temporary file {temp.name} could not be removed; delete it")
        raise


def create_key_file(path):
    """A new key file: 32 random bytes from secrets as 64 hex digits and a
    newline. An existing file is never replaced, and the key is never
    returned or printed."""
    _write_new_file(path, secrets.token_hex(32) + "\n", "ascii")


def create_lab_reference(output_dir, key_id, profile_id, run_collector, read_revisions,
                         read_smbios, report=print):
    """Capture, build, sign and write the bundle; returns (bundle, key) paths.

    The providers are run_collector(run_token) -> the collector's JSON text,
    read_revisions() -> firmware_microcode_revision's entries and
    read_smbios() -> the RawSMBIOSData buffer. An existing bundle is refused
    before anything is captured, and only a capture that echoes this run's
    fresh token is accepted. The key is created only once the payload is
    valid, and an existing key is used as it is. The bundle is verified in
    memory, written to a temporary file, verified from that file and only
    then renamed to ref-profile.json (_write_new_file)."""
    output_dir = Path(output_dir)
    bundle_path = output_dir / BUNDLE_NAME
    key_path = output_dir / KEY_NAME
    if bundle_path.exists():
        raise LabReferenceError(f"{bundle_path} already exists; move it elsewhere first "
                                "(nothing is overwritten)")
    report("[1/5] capturing CPUID on every logical processor (values are not shown)")
    run_token = secrets.token_hex(RUN_TOKEN_BYTES)
    processors = parse_capture(run_collector(run_token), run_token)
    report(f"      {len(processors)} logical processors captured")
    report("[2/5] reading the microcode revision and the BIOS identity")
    revision, note = firmware_microcode_revision(read_revisions(), len(processors))
    report("      " + MICROCODE_NOTES[note])
    digest = firmware_digest(*smbios_type0_strings(read_smbios()))
    report("[3/5] checking the capture and building the payload")
    payload = build_lab_payload(processors, revision, digest, profile_id)
    report("[4/5] preparing the signing key")
    if key_path.exists():
        key = load_reference_key(key_path)
        report(f"      the existing key {key_path.name} is used")
    else:
        output_dir.mkdir(parents=True, exist_ok=True)
        create_key_file(key_path)
        key = load_reference_key(key_path)
        report(f"      new key written to {key_path.name}: keep it private; never share, "
               "upload or commit it")
    report("[5/5] signing, writing and verifying the bundle")
    bundle = build_signed_bundle(payload, key, key_id)
    if verify_reference_bundle(bundle, key, key_id) != payload:
        raise LabReferenceError("signed bundle verification mismatch")

    def verify_from_disk(written):
        if verify_reference_file(written, key, key_id) != payload:
            raise LabReferenceError("bundle verification from disk mismatch")
    _write_new_file(bundle_path, json_text(bundle), "utf-8", verify_from_disk)
    return bundle_path, key_path


def find_clang():
    """clang from an absolute entry of PATH, or None. The working folder is
    never searched: Windows' default program search tries it before PATH,
    so a clang.* there would run instead of the toolchain and could forge
    the capture."""
    name = "clang.exe" if os.name == "nt" else "clang"
    for entry in os.environ.get("PATH", "").split(os.pathsep):
        entry = entry.strip().strip('"')
        if entry and os.path.isabs(entry):
            candidate = Path(entry) / name
            if candidate.is_file():
                return str(candidate)
    return None


def build_collector(clang, program, extra_flags=()):
    """Compile the collector to program, in program's folder. extra_flags
    serves the tests' -DLAPISID_CAPTURE_FAKE build only."""
    program = Path(program)
    build = subprocess.run([clang, *COLLECTOR_FLAGS, *extra_flags, str(COLLECTOR_SOURCE),
                            "-o", str(program)],
                           capture_output=True, text=True, check=False, cwd=program.parent)
    if build.returncode != 0:
        first = next((line.strip() for line in build.stderr.splitlines() if "error" in line), "")
        raise LabReferenceError("could not build the CPUID collector with clang"
                                + (f": {first[:300]}" if first else ""))


def run_collector_program(program, run_token):
    """The collector's JSON output, read over a pipe and never printed. The
    run token goes in the environment; without it the collector refuses. A
    failure is relayed as the collector's own [FAIL] reason, which names no
    register value."""
    program = Path(program)
    env = dict(os.environ)
    env[RUN_TOKEN_ENV] = run_token
    try:
        run = subprocess.run([str(program)], capture_output=True, text=True, env=env,
                             cwd=program.parent, timeout=COLLECTOR_TIMEOUT, check=False)
    except subprocess.TimeoutExpired:
        raise LabReferenceError("the CPUID collector did not finish in time") from None
    if run.returncode != 0:
        lines = run.stderr.strip().splitlines()
        reason = lines[-1] if lines and lines[-1].startswith("[FAIL] ") else "[FAIL] unknown error"
        raise LabReferenceError("CPUID collector: " + reason[len("[FAIL] "):])
    return run.stdout


def build_and_run_collector(run_token, extra_flags=()):
    """Build the collector in a new temporary folder, run it there and return
    its output; the folder and the program are removed afterwards."""
    clang = find_clang()
    if clang is None:
        raise LabReferenceError("clang was not found on PATH (the native tests use it too)")
    with tempfile.TemporaryDirectory(prefix="lapisid-capture-") as work:
        program = Path(work) / "lapisid_cpu_capture.exe"
        build_collector(clang, program, extra_flags)
        return run_collector_program(program, run_token)


def _processor_index(name):
    if not name.isdigit() or (len(name) > 1 and name[0] == "0"):
        raise LabReferenceError("Update Revision: unexpected CentralProcessor subkey")
    return int(name)


def read_registry_revisions():
    """[(Update Revision, Previous Update Revision or None)] for subkeys 0..N-1
    of CentralProcessor, which must be exactly those numbers. Update Revision
    must be a binary value with data. Previous Update Revision may be
    missing; an empty one counts as missing."""
    import winreg
    entries = []
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, CENTRAL_PROCESSOR_KEY) as root:
            names = [winreg.EnumKey(root, index) for index in range(winreg.QueryInfoKey(root)[0])]
            indexes = sorted(_processor_index(name) for name in names)
            if indexes != list(range(len(indexes))):
                raise LabReferenceError("Update Revision: CentralProcessor subkeys are not 0..N-1")
            for index in indexes:
                with winreg.OpenKey(root, str(index)) as key:
                    current, kind = winreg.QueryValueEx(key, "Update Revision")
                    # winreg returns None for an empty binary value.
                    if kind != winreg.REG_BINARY or type(current) is not bytes:
                        raise LabReferenceError("Update Revision: not a binary value with data")
                    try:
                        previous, kind = winreg.QueryValueEx(key, "Previous Update Revision")
                    except FileNotFoundError:
                        previous = None
                    else:
                        if kind != winreg.REG_BINARY or (previous is not None
                                                         and type(previous) is not bytes):
                            raise LabReferenceError("Previous Update Revision: not a binary value")
                    entries.append((current, previous))
    except OSError:
        raise LabReferenceError("Update Revision: the registry values cannot be read") from None
    return entries


def read_smbios_table():
    """The RawSMBIOSData buffer from GetSystemFirmwareTable('RSMB', 0)."""
    import ctypes
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    get_table = kernel32.GetSystemFirmwareTable
    get_table.argtypes = [ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32]
    get_table.restype = ctypes.c_uint32
    size = get_table(SMBIOS_PROVIDER_RSMB, 0, None, 0)
    if size == 0:
        raise LabReferenceError("SMBIOS: the firmware table is not available")
    buffer = ctypes.create_string_buffer(size)
    written = get_table(SMBIOS_PROVIDER_RSMB, 0, buffer, size)
    if written == 0 or written > size:
        raise LabReferenceError("SMBIOS: the firmware table cannot be read")
    return buffer.raw[:written]


def _is_windows():
    return os.name == "nt"


def _fail(reason, exc=None):
    """Print the closing [FAIL] line, with the notes of exc, and return 2.
    The step lines on stdout are buffered when stdout is a pipe or a file,
    so stdout is flushed first: the [FAIL] line stays last even when both
    streams go to one place."""
    try:
        sys.stdout.flush()
    except (OSError, ValueError):
        pass
    notes = getattr(exc, "__notes__", None) or []
    print("[FAIL] " + "; ".join([reason, *notes]), file=sys.stderr)
    return 2


def main(argv=None):
    configure_console()
    parser = argparse.ArgumentParser(
        description="Owner-run: capture this PC's CPU reference natively, then create and "
                    "verify the signed v2 bundle. Prints no register value, BIOS string or key.")
    parser.add_argument("--output-dir", default=str(ROOT / "lab-output"),
                        help="folder for ref-profile.json and ref-signing.hex (default: lab-output)")
    parser.add_argument("--key-id", default=DEFAULT_KEY_ID, help="signer identifier stored in the bundle")
    parser.add_argument("--profile-id", default=DEFAULT_PROFILE_ID, help="profile identifier, lab-...")
    args = parser.parse_args(argv)
    if not _is_windows():
        return _fail("run this on the Windows lab PC itself")
    try:
        bundle_path, key_path = create_lab_reference(
            args.output_dir, args.key_id, args.profile_id, build_and_run_collector,
            read_registry_revisions, read_smbios_table)
        passed = (f"[PASS] lab CPU reference v2 created and verified: {bundle_path.name} "
                  f"(signed with key-id {args.key_id}; key in {key_path.name})")
    except (LabReferenceError, ReferenceProfileError, ProfileError, OSError) as exc:
        return _fail(str(exc), exc)
    except KeyboardInterrupt as exc:
        return _fail(INTERRUPTED, exc)
    print(passed)
    return 0


if __name__ == "__main__":
    sys.exit(main())
