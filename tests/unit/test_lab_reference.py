"""Host-side tests of the owner-run lab reference tool, with synthetic data.

Nothing here reads the host: the collector runs only in its
LAPISID_CAPTURE_FAKE build, checked for its marker before every run; the real
build is linked and never run; the registry and SMBIOS readers get fake
winreg and kernel32 objects; and main() runs with every provider replaced,
inside a sandbox that makes any other way to the host fail loudly.
"""

import contextlib
import ctypes
import errno
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import lapisid_files as files
import lapisid_lab_reference as lab
from lapisid_profiles import ProfileError
from lapisid_reference_profiles import (
    ReferenceProfileError, build_signed_bundle, load_reference_key,
    verify_reference_bundle, verify_reference_file,
)

TOOL_PATH = ROOT / "tools/lapisid_lab_reference.py"
PROBE_PATH = ROOT / "tests/unit/interrupt_probe.py"
# Starts the probe from python -c. Python flushes stdout before
# sys.excepthook when it runs a script file, but not for python -c or
# python -m: only there is the hook's own flush seen (run 33i, H4).
PROBE_FROM_C = "import runpy, sys; del sys.argv[0]; runpy.run_path(sys.argv[0], run_name='__main__')"
# The probe's faults in the hook, each with the hook's resulting stderr
# (writer review FY-C-2, FY-T-1).
HOOK_FAULTS = (("--stdout-none", "[FAIL] interrupted\n"), ("--flush-interrupts", "[FAIL] interrupted\n"),
               ("--fileno-interrupts", "[FAIL] interrupted\n"), ("--notes-interrupt", "[FAIL] interrupted\n"),
               ("--print-interrupts", ""))
COLLECTOR_SOURCE = ROOT / "tools/cpu_reference_capture/lapisid_cpu_capture.c"
SVM_CAPABILITY_HEADER = ROOT / "src/vmm/svm/svm_capability.h"
KEY_ID = "lab-ref-signer-test"
RUN = "0123456789abcdef" * 2
OTHER_RUN = "fedcba9876543210" * 2
FAKE = ("-DLAPISID_CAPTURE_FAKE",)
# Only the fake build reads LAPISID_CAPTURE_FAKE_FAIL, so only its binary
# carries the name (CollectorSourceTests pins that).
FAKE_MARKER = b"LAPISID_CAPTURE_FAKE_FAIL"
# Synthetic values, chosen to be easy to find in any output.
SIGNATURE = 0x00A20F12
MICROCODE = 0x0A2012F0
OTHER_MICROCODE = 0x0A2012E1
THIRD_MICROCODE = 0x0A2012D2
LEAF1_ECX = 0x7EF8320B
LEAF1_EDX = 0x178BFBFF
LEAF1_EDX_HTT = 1 << 28
VENDOR = (0x68747541, 0x444D4163, 0x69746E65)  # EBX, ECX, EDX: "AuthenticAMD"
INTEL = (0x756E6547, 0x6C65746E, 0x49656E69)   # EBX, ECX, EDX: "GenuineIntel"
BIOS = (b"Synthetic Firmware Vendor", b"SYN.9.87", b"03/04/2026")
DISTINCT = 0x5EC2E7AA
TEST_KEY = bytes(range(32))  # the public fixture key, never a lab key
# No message or report line may contain these, in hex or in decimal.
PRIVATE_VALUES = (SIGNATURE, MICROCODE, OTHER_MICROCODE, THIRD_MICROCODE, LEAF1_ECX, LEAF1_EDX,
                  DISTINCT)


def assert_no_values(test, text, values=PRIVATE_VALUES):
    lowered = text.lower()
    for value in values:
        test.assertNotIn(f"{value:x}", lowered)
        test.assertNotIn(str(value), lowered)


class HostAccess(AssertionError):
    """A test reached something that could read the host."""


def refuse_host(*args, **kwargs):
    raise HostAccess("a test reached the host")


class RefusingModule:
    """winreg or ctypes.windll stand-in: any use fails loudly."""

    def __getattr__(self, name):
        if name.startswith("__"):
            raise AttributeError(name)
        raise HostAccess(f"a test reached the host through {name}")


@contextlib.contextmanager
def host_sandbox():
    """What main() could use to reach the host, made to fail, independent of
    how main() is wired: no clang on PATH, no child process, and winreg and
    the kernel32 loaders replaced."""
    with mock.patch.dict(os.environ, {"PATH": ""}), \
            mock.patch.object(subprocess, "run", refuse_host), \
            mock.patch.object(subprocess, "Popen", refuse_host), \
            mock.patch.dict(sys.modules, {"winreg": RefusingModule()}), \
            mock.patch.object(ctypes, "WinDLL", refuse_host, create=True), \
            mock.patch.object(ctypes, "windll", RefusingModule(), create=True):
        yield


def assert_fake_build(program):
    """Refuse to run anything but the fake collector build, whatever flags
    reached clang."""
    if FAKE_MARKER not in Path(program).read_bytes():
        raise HostAccess("not the LAPISID_CAPTURE_FAKE build of the collector; it is not run")


def folder_names(folder):
    return sorted(path.name for path in Path(folder).iterdir())


def lp_registers(number, threads, vendor=VENDOR, htt=True):
    """One LP of a synthetic package: LogicalProcessorCount and NC + 1 =
    threads, the smallest ApicIdSize for them, initial APIC ID = number,
    interface leaves zero as on bare metal."""
    ebx, ecx, edx = vendor
    apic_id_size = (threads - 1).bit_length()
    registers = {
        0x00000000: (0x10, ebx, ecx, edx),
        0x00000001: (SIGNATURE, (number << 24) | (threads << 16) | 0x800, LEAF1_ECX,
                     LEAF1_EDX if htt else LEAF1_EDX & ~LEAF1_EDX_HTT),
        0x80000000: (0x80000023, ebx, ecx, edx),
        0x80000008: (0x3030, 0, (apic_id_size << 12) | (threads - 1), 0),
    }
    for leaf in lab.INTERFACE_LEAVES:
        registers[leaf] = (0, 0, 0, 0)
    return registers


def synthetic(count=4, threads=None, vendor=VENDOR, htt=True):
    threads = count if threads is None else threads
    return [(number, lp_registers(number, threads, vendor, htt)) for number in range(count)]


def capture_document(processors, run=RUN):
    return {"format": lab.CAPTURE_FORMAT, "run": run, "logical_processors": [
        {"number": number, "leaves": [[leaf, 0, *registers[leaf]] for leaf in lab.CAPTURE_LEAVES]}
        for number, registers in processors]}


def capture_text(processors, run=RUN):
    return json.dumps(capture_document(processors, run))


def set_register(processors, number, leaf, index, value):
    registers = dict(processors[number][1])
    values = list(registers[leaf])
    values[index] = value
    registers[leaf] = tuple(values)
    processors[number] = (processors[number][0], registers)


def revision_bytes(value, high=True):
    return bytes(4) + value.to_bytes(4, "little") if high else value.to_bytes(4, "little") + bytes(4)


def smbios_structure(kind, handle, body, strings):
    formatted = bytes([kind, 4 + len(body)]) + handle.to_bytes(2, "little") + body
    tail = b"".join(value + b"\x00" for value in strings) + b"\x00" if strings else b"\x00\x00"
    return formatted + tail


def type0(vendor=1, version=2, date=3, strings=BIOS, length=0x18):
    body = bytearray(length - 4)
    body[0x04 - 4], body[0x05 - 4], body[0x08 - 4] = vendor, version, date
    return smbios_structure(0, 0, bytes(body), list(strings))


def type1():
    """A system structure whose strings must not reach the digest."""
    body = bytearray(0x1B - 4)
    body[0x04 - 4], body[0x05 - 4], body[0x07 - 4] = 1, 2, 3
    return smbios_structure(1, 1, bytes(body), [b"Synthetic Maker", b"Synthetic Product", b"SYNTHETIC-SN"])


END = smbios_structure(127, 0xFFFF, b"", [])


def raw_smbios(*structures, length_delta=0):
    table = b"".join(structures)
    return bytes([0, 3, 4, 0]) + (len(table) + length_delta).to_bytes(4, "little") + table


def expected_digest(vendor, version, date):
    return hashlib.sha256(b"LAPISID-FIRMWARE-SMBIOS0-V1\x00" + vendor + b"\x00" + version + b"\x00"
                          + date + b"\x00").hexdigest()


def gate_leaf1_masks():
    """The LAPISID_CPUID_LEAF1_* masks of the SVM gate, read from its header."""
    masks = {}
    text = SVM_CAPABILITY_HEADER.read_text(encoding="utf-8")
    for name, expression in re.findall(r"^#define (LAPISID_CPUID_LEAF1_\w+) (.+)$", text, re.M):
        literal = re.fullmatch(r"UINT32_C\((0x[0-9a-fA-F]+)\)", expression.strip())
        shift = re.fullmatch(r"\(UINT32_C\(1\) << (\d+)\)", expression.strip())
        if literal:
            masks[name] = int(literal.group(1), 16)
        elif shift:
            masks[name] = 1 << int(shift.group(1))
        else:
            raise AssertionError(f"{name}: unexpected mask expression")
    return masks


class FailingStream:
    """Writes the start of the text, then fails like a full disk or an
    interrupt would."""

    def __init__(self, stream, error):
        self.stream = stream
        self.error = error

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False

    @property
    def closed(self):
        """As on a real stream: the writer's cleanup reads it."""
        return self.stream.closed

    def close(self):
        """Like a real stream's close: closing twice does nothing."""
        self.stream.close()

    def write(self, text):
        self.stream.write(text[:16])
        self.stream.flush()
        raise self.error


def is_temporary(path):
    """A temporary file of the shared writer: .lapisid-<128 random bits>.tmp."""
    return re.fullmatch(r"\.lapisid-[0-9a-f]{32}\.tmp", Path(path).name) is not None


@contextlib.contextmanager
def creating_temporary_of(name, create):
    """files.create_new as usual, except for the temporary file of a write
    to the file called name: create(path, real_create_new) makes that one.
    Its name does not carry the final one, so the write in progress is
    followed through lab.write_new_file."""
    real_write = lab.write_new_file
    real_create = files.create_new
    targets = []

    def write(path, *args, **kwargs):
        targets.append(Path(path).name)
        try:
            return real_write(path, *args, **kwargs)
        finally:
            targets.pop()

    def create_new(path):
        if targets and targets[-1] == name and is_temporary(path):
            return create(path, real_create)
        return real_create(path)
    with mock.patch.object(lab, "write_new_file", write), \
            mock.patch.object(files, "create_new", create_new):
        yield


def failing_new_file(name, error):
    """The new temporary file for name fails while it is written."""
    return creating_temporary_of(name, lambda path, real: FailingStream(real(path), error))


def interrupted_creation(name):
    """KeyboardInterrupt as Ctrl+C can deliver it on return from
    files.create_new: the temporary file for name exists and its stream is
    already closed again (CPython drops the new file object while
    unwinding)."""
    def create(path, real):
        real(path).close()
        raise KeyboardInterrupt
    return creating_temporary_of(name, create)


class CaptureParsingTests(unittest.TestCase):
    def assert_refused(self, document_or_text, reason, run=RUN):
        text = document_or_text if isinstance(document_or_text, str) else json.dumps(document_or_text)
        with self.assertRaises(lab.LabReferenceError) as caught:
            lab.parse_capture(text, run)
        self.assertIn(reason, str(caught.exception))
        assert_no_values(self, str(caught.exception))

    def test_round_trip(self):
        processors = synthetic(4)
        self.assertEqual(lab.parse_capture(capture_text(processors), RUN), processors)
        self.assertEqual(len(lab.CAPTURE_LEAVES), 260)

    def test_boundaries_accepted(self):
        for count in (1, 64):
            processors = synthetic(count)
            parsed = lab.parse_capture(capture_text(processors), RUN)
            self.assertEqual([number for number, _ in parsed], list(range(count)))
        processors = synthetic(2)
        for number in range(2):
            set_register(processors, number, 0x400000FF, 3, 0xFFFFFFFF)
        self.assertEqual(lab.parse_capture(capture_text(processors), RUN), processors)

    def test_document_refusals(self):
        good = capture_document(synthetic(2))
        self.assert_refused("{", "not valid JSON")
        # A number past int()'s digit limit raises a plain ValueError in json.
        self.assert_refused('{"format": ' + "1" * 5000 + "}", "not valid JSON")
        self.assert_refused("[" * 200000 + "]" * 200000, "nested too deeply")
        self.assert_refused('{"format": "a", "format": "b", "logical_processors": []}', "duplicate JSON key")
        self.assert_refused([], "unexpected document shape")
        self.assert_refused(dict(good, extra=1), "unexpected document shape")
        self.assert_refused({key: value for key, value in good.items() if key != "run"},
                            "unexpected document shape")
        self.assert_refused(dict(good, format="lapisid-cpu-capture-v0"), "unknown format")
        self.assert_refused(good, "not the output of this run", run=OTHER_RUN)
        self.assert_refused(dict(good, run=5), "not the output of this run")
        self.assert_refused(dict(good, logical_processors=[]), "1..64 logical processors")
        many = capture_document(synthetic(1))["logical_processors"] * 65
        self.assert_refused(dict(good, logical_processors=many), "1..64 logical processors")
        with self.assertRaises(lab.LabReferenceError) as caught:
            lab.parse_capture(None, RUN)
        self.assertIn("no output", str(caught.exception))

    def test_entry_refusals(self):
        def changed(change):
            document = capture_document(synthetic(2))
            change(document["logical_processors"])
            return document
        self.assert_refused(changed(lambda lps: lps[1].update(extra=1)), "unexpected shape")
        for bad in (True, -1, 64, "1", 1.0):
            self.assert_refused(changed(lambda lps, bad=bad: lps[1].update(number=bad)), "bad LP number")
        self.assert_refused(changed(lambda lps: lps[1].update(number=0)), "strictly ascending")
        self.assert_refused(changed(lambda lps: lps.reverse()), "strictly ascending")
        self.assert_refused(changed(lambda lps: lps[0]["leaves"].pop()), "exactly 260 leaves")
        self.assert_refused(changed(lambda lps: lps[0]["leaves"].append(lps[0]["leaves"][0])),
                            "exactly 260 leaves")

    def test_row_refusals(self):
        def row_changed(index, change):
            document = capture_document(synthetic(2))
            change(document["logical_processors"][1]["leaves"][index])
            return document
        swapped = capture_document(synthetic(2))
        rows = swapped["logical_processors"][0]["leaves"]
        rows[2], rows[3] = rows[3], rows[2]
        self.assert_refused(swapped, "leaf 0x80000000 is missing, out of order or malformed")
        cases = [
            (1, lambda row: row.__setitem__(1, 1)),
            (1, lambda row: row.__setitem__(2, 1 << 32)),
            (1, lambda row: row.__setitem__(3, -1)),
            (1, lambda row: row.__setitem__(4, True)),
            (1, lambda row: row.__setitem__(5, 1.0)),
            (1, lambda row: row.pop()),
            (1, lambda row: row.append(0)),
            (259, lambda row: row.__setitem__(0, 0x40000100)),
        ]
        for index, change in cases:
            self.assert_refused(row_changed(index, change), "is missing, out of order or malformed")


class PayloadTests(unittest.TestCase):
    def build(self, processors, microcode=MICROCODE, digest=None):
        digest = expected_digest(*BIOS) if digest is None else digest
        return lab.build_lab_payload(processors, microcode, digest)

    def assert_refused(self, processors, reason, error=lab.LabReferenceError):
        with self.assertRaises(error) as caught:
            self.build(processors)
        self.assertIn(reason, str(caught.exception))
        assert_no_values(self, str(caught.exception))
        return caught.exception

    def test_valid_payload(self):
        processors = synthetic(4)
        payload = self.build(processors)
        model = payload["model"]
        self.assertEqual(model["vendor_id"], b"AuthenticAMD".hex())
        self.assertEqual(model["backend"], "svm")
        self.assertEqual(model["sensitivity"], "host-private")
        self.assertEqual(model["signature"], SIGNATURE)
        self.assertEqual(model["microcode_revision"], MICROCODE)
        self.assertEqual(model["firmware_sha256"], expected_digest(*BIOS))
        self.assertEqual(model["profile_id"], lab.DEFAULT_PROFILE_ID)
        self.assertEqual(payload["capture"]["leaf1"]["ebx"], processors[0][1][1][1])
        self.assertEqual(payload["topology"], {"logical_processor_count": 4, "address_leaf_ecx": 0x2003})
        self.assertEqual([entry["leaf"] for entry in payload["interface_responses"]],
                         list(lab.INTERFACE_LEAVES))
        bundle = build_signed_bundle(payload, TEST_KEY, KEY_ID)
        self.assertEqual(verify_reference_bundle(bundle, TEST_KEY, KEY_ID), payload)

    def test_lab_shaped_topology(self):
        payload = self.build(synthetic(16))
        self.assertEqual(payload["topology"], {"logical_processor_count": 16, "address_leaf_ecx": 0x400F})

    def test_boundaries_accepted(self):
        intel = synthetic(4, vendor=INTEL)
        for number in range(4):
            set_register(intel, number, 0x80000000, 0, 0x80000008)
        self.assertEqual(self.build(intel)["model"]["backend"], "vmx")
        single = self.build(synthetic(1, htt=False))
        self.assertEqual(single["topology"], {"logical_processor_count": 1, "address_leaf_ecx": 0})
        full = synthetic(4)
        for number in range(4):
            set_register(full, number, 0x400000FF, 0, 0xFFFFFFFF)
        self.assertEqual(self.build(full)["interface_responses"][-1]["result"]["eax"], 0xFFFFFFFF)

    def test_per_lp_fields_may_differ(self):
        processors = synthetic(4)
        set_register(processors, 2, 1, 2, processors[2][1][1][2] ^ (1 << 27))  # OSXSAVE
        set_register(processors, 3, 1, 3, processors[3][1][1][3] ^ (1 << 9))   # EDX.APIC
        payload = self.build(processors)
        self.assertEqual(payload["capture"]["leaf1"]["ecx"], processors[0][1][1][2])

    def test_leaf1_mask_is_the_gate_mask(self):
        gate = gate_leaf1_masks()
        self.assertEqual(lab.LEAF1_EBX_APIC_ID, gate["LAPISID_CPUID_LEAF1_EBX_APIC_ID"])
        self.assertEqual(lab.LEAF1_ECX_OSXSAVE, gate["LAPISID_CPUID_LEAF1_ECX_OSXSAVE"])
        self.assertEqual(lab.LEAF1_ECX_HYPERVISOR, gate["LAPISID_CPUID_LEAF1_ECX_HYPERVISOR"])
        self.assertEqual(lab.LEAF1_EDX_APIC, gate["LAPISID_CPUID_LEAF1_EDX_APIC"])
        self.assertEqual(lab.LEAF1_MASK, (0xFFFFFFFF, 0x00FFFFFF, 0x77FFFFFF, 0xFFFFFDFF))

    def test_intel_backend(self):
        self.assertEqual(self.build(synthetic(4, vendor=INTEL))["model"]["backend"], "vmx")

    def test_refusals(self):
        def with_change(number, leaf, index, value, count=4):
            processors = synthetic(count)
            set_register(processors, number, leaf, index, value)
            return processors
        hypervisor = synthetic(4)
        set_register(hypervisor, 3, 1, 2, hypervisor[3][1][1][2] | (1 << 31))
        self.assertIn("LP 3", str(self.assert_refused(hypervisor, "reports a hypervisor")))
        self.assert_refused(with_change(1, 0, 0, 0x11), "leaf 0x00000000 differs between LP 0 and LP 1")
        self.assert_refused(with_change(2, 1, 0, SIGNATURE + 1), "leaf 0x00000001 differs")
        self.assert_refused(with_change(1, 1, 2, 0x7EF8320A), "leaf 0x00000001 differs")
        self.assert_refused(with_change(1, 1, 1, 0x00040800), "same initial APIC ID")
        # Leaf 1 EBX outside the APIC ID: LogicalProcessorCount, then CLFLUSH.
        self.assert_refused(with_change(2, 1, 1, (2 << 24) | (8 << 16) | 0x800), "leaf 0x00000001 differs")
        self.assert_refused(with_change(2, 1, 1, (2 << 24) | (4 << 16) | 0x1000), "leaf 0x00000001 differs")
        self.assert_refused(with_change(0, 0x80000000, 0, 0x80000007), "differs")
        low_ext = synthetic(2)
        for number in range(2):
            set_register(low_ext, number, 0x80000000, 0, 0x80000007)
        self.assert_refused(low_ext, "does not report Fn8000_0008")
        self.assert_refused(with_change(3, 0x80000008, 1, DISTINCT), "leaf 0x80000008 differs")
        self.assert_refused(with_change(3, 0x400000FF, 3, DISTINCT), "leaf 0x400000ff differs")
        self.assert_refused(with_change(1, 0x40000000, 0, DISTINCT), "leaf 0x40000000 differs")
        odd_vendor = synthetic(2, vendor=(0x68747541, 0x444D4164, 0x69746E65))
        self.assert_refused(odd_vendor, "unsupported processor vendor")
        self.assert_refused(synthetic(4, threads=8), "whole packages", ReferenceProfileError)
        self.assert_refused([], "no logical processor")


class MicrocodeTests(unittest.TestCase):
    def test_decode(self):
        self.assertEqual(lab.decode_update_revision(revision_bytes(MICROCODE)), MICROCODE)
        self.assertEqual(lab.decode_update_revision(revision_bytes(MICROCODE, high=False)), MICROCODE)
        for raw in (bytes(8), MICROCODE.to_bytes(4, "little") * 2, bytes(7), bytes(9),
                    bytearray(revision_bytes(MICROCODE)), None, "0" * 8):
            with self.assertRaises(lab.LabReferenceError) as caught:
                lab.decode_update_revision(raw)
            assert_no_values(self, str(caught.exception))

    def test_firmware_revision(self):
        running = revision_bytes(MICROCODE)
        earlier = revision_bytes(OTHER_MICROCODE)
        pick = lab.firmware_microcode_revision
        accepted = [
            ([(running, None)] * 4, (MICROCODE, "no-previous")),
            ([(running, bytes(8))] * 4, (MICROCODE, "no-previous")),
            ([(running, running)] * 4, (MICROCODE, "unchanged")),
            ([(running, running), (running, None)] * 2, (MICROCODE, "unchanged")),
            ([(running, earlier)] * 4, (OTHER_MICROCODE, "replaced")),
            # SMT: Windows reached the second thread of each core after the
            # first had loaded the new revision.
            ([(running, earlier), (running, running)] * 2, (OTHER_MICROCODE, "replaced")),
            ([(running, earlier), (running, None)] * 2, (OTHER_MICROCODE, "replaced")),
            ([(running, earlier), (running, bytes(8))] * 2, (OTHER_MICROCODE, "replaced")),
            # AMD keeps the revision in the low doubleword.
            ([(revision_bytes(MICROCODE, high=False), revision_bytes(OTHER_MICROCODE, high=False))] * 4,
             (OTHER_MICROCODE, "replaced")),
        ]
        for entries, expected in accepted:
            self.assertEqual(pick(entries, 4), expected)

    def test_firmware_revision_refusals(self):
        running = revision_bytes(MICROCODE)
        earlier = revision_bytes(OTHER_MICROCODE)
        third = revision_bytes(THIRD_MICROCODE)
        refusals = [
            ([(running, None)] * 3, 4, "different number of processors"),
            ([(running, None)] * 4, 3, "different number of processors"),
            ([(running, None)] * 3 + [(earlier, None)], 4,
             "Update Revision: the logical processors report different revisions"),
            ([(running, earlier), (running, third)] * 2, 4, "more than one earlier revision"),
            ([(running, bytes(7))] * 4, 4, "expected eight bytes"),
            ([(bytes(8), None)] * 4, 4, "exactly one nonzero doubleword"),
            ([(running, MICROCODE.to_bytes(4, "little") * 2)] * 4, 4, "exactly one nonzero doubleword"),
        ]
        for entries, count, reason in refusals:
            with self.assertRaises(lab.LabReferenceError) as caught:
                lab.firmware_microcode_revision(entries, count)
            self.assertIn(reason, str(caught.exception))
            assert_no_values(self, str(caught.exception))


class SmbiosTests(unittest.TestCase):
    def assert_refused(self, raw, reason):
        with self.assertRaises(lab.LabReferenceError) as caught:
            lab.smbios_type0_strings(raw)
        self.assertIn(reason, str(caught.exception))
        for value in BIOS:
            self.assertNotIn(value.decode(), str(caught.exception))

    def test_type0_strings_and_digest(self):
        raw = raw_smbios(type1(), type0(), END)
        self.assertEqual(lab.smbios_type0_strings(raw), BIOS)
        self.assertEqual(lab.firmware_digest(*BIOS), expected_digest(*BIOS))
        reordered = raw_smbios(type0(vendor=3, version=1, date=2, strings=(BIOS[1], BIOS[2], BIOS[0])), END)
        self.assertEqual(lab.smbios_type0_strings(reordered), BIOS)
        self.assertEqual(lab.smbios_type0_strings(raw_smbios(type0(length=0x12))), BIOS)
        trailing = raw_smbios(type0(), END) + b"\xff" * 5
        self.assertEqual(lab.smbios_type0_strings(trailing), BIOS)
        after_end = raw_smbios(type0(), END, b"\x00\x02")
        self.assertEqual(lab.smbios_type0_strings(after_end), BIOS)
        newer = (BIOS[0], b"SYN.9.88", BIOS[2])
        self.assertNotEqual(lab.firmware_digest(*newer), lab.firmware_digest(*BIOS))
        plain = hashlib.sha256(b"\x00".join(BIOS) + b"\x00").hexdigest()
        self.assertNotEqual(lab.firmware_digest(*BIOS), plain)

    def test_refusals(self):
        self.assert_refused(b"\x00" * 7, "buffer too short")
        self.assert_refused(raw_smbios(type0(), END, length_delta=1), "exceeds the buffer")
        self.assert_refused(raw_smbios(b"\x00\x18\x00"), "truncated structure header")
        self.assert_refused(raw_smbios(b"\x01\x03\x00\x00\x00\x00"), "length out of range")
        self.assert_refused(raw_smbios(b"\x01\x20\x00\x00\x00\x00"), "length out of range")
        self.assert_refused(raw_smbios(type0()[:-1]), "string-set terminator")
        empty = type0()[:0x18] + b"\x00abc\x00\x00"
        self.assert_refused(raw_smbios(empty, END), "empty string")
        self.assert_refused(raw_smbios(type1(), END), "no type 0 structure")
        self.assert_refused(raw_smbios(END, type0()), "no type 0 structure")
        self.assert_refused(raw_smbios(type0(), type0(), END), "more than one type 0")
        self.assert_refused(raw_smbios(type0(length=0x11), END), "type 0 structure too short")
        self.assert_refused(raw_smbios(type0(vendor=0), END), "string is missing")
        self.assert_refused(raw_smbios(type0(date=4), END), "past the string set")
        self.assert_refused(raw_smbios(type0(strings=()), END), "past the string set")
        for strings in ((b"", BIOS[1], BIOS[2]), (BIOS[0], b"a\x00b", BIOS[2]), ("text", BIOS[1], BIOS[2])):
            with self.assertRaises(lab.LabReferenceError):
                lab.firmware_digest(*strings)


class NewFileTests(unittest.TestCase):
    def setUp(self):
        self.work = tempfile.TemporaryDirectory()
        self.folder = Path(self.work.name)

    def tearDown(self):
        self.work.cleanup()

    def test_new_key_file_format(self):
        path = self.folder / "fresh.hex"
        lab.create_key_file(path)
        text = path.read_text(encoding="ascii")
        self.assertEqual(len(text), 65)
        self.assertTrue(text.endswith("\n"))
        self.assertEqual(len(load_reference_key(path)), 32)
        with self.assertRaises(lab.LabReferenceError) as caught:
            lab.create_key_file(path)
        self.assertEqual(str(caught.exception), "fresh.hex already exists; nothing was replaced")
        self.assertEqual(path.read_text(encoding="ascii"), text)
        self.assertEqual(folder_names(self.folder), ["fresh.hex"])

    def test_key_is_fresh_from_secrets(self):
        returned = []
        real = lab.secrets.token_hex

        def recording(nbytes):
            returned.append(real(nbytes))
            return returned[-1]
        path = self.folder / "spied.hex"
        with mock.patch.object(lab.secrets, "token_hex", side_effect=recording) as token_hex:
            lab.create_key_file(path)
        token_hex.assert_called_once_with(32)
        self.assertEqual(path.read_text(encoding="ascii"), returned[0] + "\n")
        first, second = self.folder / "one.hex", self.folder / "two.hex"
        lab.create_key_file(first)
        lab.create_key_file(second)
        keys = {load_reference_key(first), load_reference_key(second)}
        self.assertEqual(len(keys), 2)
        self.assertNotIn(TEST_KEY, keys)

    def test_failed_or_interrupted_write_leaves_no_file(self):
        path = self.folder / "key.hex"
        with mock.patch.object(lab.secrets, "token_hex", return_value="é" * 64):
            with self.assertRaises(UnicodeEncodeError):
                lab.create_key_file(path)
        self.assertEqual(folder_names(self.folder), [])
        for error in (OSError(errno.ENOSPC, "No space left on device"), KeyboardInterrupt()):
            with self.subTest(error=type(error).__name__):
                with failing_new_file("key.hex", error), self.assertRaises(type(error)):
                    lab.create_key_file(path)
                self.assertEqual(folder_names(self.folder), [])

    def test_interrupt_while_the_file_is_created(self):
        # Review 2: Ctrl+C handled on return from open(), before any write,
        # left an empty key file that blocked every later run.
        with interrupted_creation("key.hex"), self.assertRaises(KeyboardInterrupt):
            lab.create_key_file(self.folder / "key.hex")
        self.assertEqual(folder_names(self.folder), [])

    def test_data_reaches_the_disk_before_the_name(self):
        # docs/18 section 26: the lab writer never flushed the new file to
        # the disk, so a power loss just after the rename could leave
        # ref-signing.hex or ref-profile.json named but empty.
        events = []
        real_fsync, real_rename, real_link = os.fsync, os.rename, os.link

        def fsync(descriptor):
            events.append(("fsync", os.fstat(descriptor).st_size))
            real_fsync(descriptor)

        def rename(source, target):
            events.append(("name", Path(target).name))
            real_rename(source, target)

        def link(source, target):
            events.append(("name", Path(target).name))
            real_link(source, target)
        with mock.patch.object(files.os, "fsync", fsync), mock.patch.object(files.os, "rename", rename), \
                mock.patch.object(files.os, "link", link):
            lab.create_key_file(self.folder / "key.hex")
        self.assertEqual(events, [("fsync", 65), ("name", "key.hex")])
        # A failed flush leaves no file at all.
        with mock.patch.object(files.os, "fsync", side_effect=OSError(errno.EIO, "I/O error (simulated)")):
            with self.assertRaises(OSError):
                lab.create_key_file(self.folder / "other.hex")
        self.assertEqual(folder_names(self.folder), ["key.hex"])

    def test_new_files_are_created_owner_only(self):
        # docs/18 section 26: the key file took the default mode, readable
        # by every account where modes apply (POSIX); now 0600 there.
        opened = []
        real_open = os.open

        def spy(path, flags, mode=0o777, **keywords):
            opened.append((Path(path).name, flags, mode))
            return real_open(path, flags, mode, **keywords)
        with mock.patch.object(files.os, "open", spy):
            lab.create_key_file(self.folder / "key.hex")
        self.assertEqual(len(opened), 1)
        name, flags, mode = opened[0]
        self.assertTrue(is_temporary(name))
        self.assertEqual(flags & (os.O_CREAT | os.O_EXCL), os.O_CREAT | os.O_EXCL)
        self.assertEqual(mode, 0o600)
        self.assertEqual(folder_names(self.folder), ["key.hex"])

    def test_existing_file_is_never_touched(self):
        path = self.folder / "taken.txt"
        path.write_text("keep", encoding="ascii")
        with self.assertRaises(lab.LabReferenceError) as caught:
            lab._write_new_file(path, "new", "ascii")
        self.assertIn("already exists; nothing was replaced", str(caught.exception))
        self.assertEqual(path.read_text(encoding="ascii"), "keep")
        self.assertEqual(folder_names(self.folder), ["taken.txt"])

    def test_check_sees_the_complete_file_before_it_gets_its_name(self):
        path = self.folder / "data.txt"
        seen = []

        def check(temporary):
            seen.append((temporary.parent, is_temporary(temporary),
                         temporary.read_bytes(), path.exists()))
        lab._write_new_file(path, "line one\nline two\n", "ascii", check)
        self.assertEqual(seen, [(self.folder, True, b"line one\nline two\n", False)])
        self.assertEqual(path.read_bytes(), b"line one\nline two\n")
        self.assertEqual(folder_names(self.folder), ["data.txt"])

    def test_failing_or_interrupted_check_leaves_no_file(self):
        for error in (lab.LabReferenceError("check failed"), KeyboardInterrupt()):
            with self.subTest(error=type(error).__name__):
                def check(temporary, error=error):
                    raise error
                with self.assertRaises(type(error)):
                    lab._write_new_file(self.folder / "data.txt", "text", "ascii", check)
                self.assertEqual(folder_names(self.folder), [])

    def test_temporary_names_are_fresh(self):
        names = []

        def check(temporary):
            names.append(temporary.name)
        lab._write_new_file(self.folder / "one.txt", "1", "ascii", check)
        lab._write_new_file(self.folder / "two.txt", "2", "ascii", check)
        self.assertEqual(len(names), 2)
        for name in names:
            self.assertRegex(name, r"^\.lapisid-[0-9a-f]{32}\.tmp$")
        self.assertNotEqual(names[0], names[1])
        self.assertEqual(folder_names(self.folder), ["one.txt", "two.txt"])

    @unittest.skipUnless(os.name == "nt", "os.rename refuses an existing target on Windows only")
    def test_interrupt_around_the_rename(self):
        real_rename = os.rename

        def before(source, target):
            raise KeyboardInterrupt

        def after(source, target):
            real_rename(source, target)
            raise KeyboardInterrupt
        with mock.patch.object(files.os, "rename", before), self.assertRaises(KeyboardInterrupt):
            lab._write_new_file(self.folder / "data.txt", "text", "ascii")
        self.assertEqual(folder_names(self.folder), [])
        with mock.patch.object(files.os, "rename", after), self.assertRaises(KeyboardInterrupt) as caught:
            lab._write_new_file(self.folder / "data.txt", "text", "ascii")
        # Once the name is given, the file under it is complete, and nothing
        # is reported as left over.
        self.assertEqual(folder_names(self.folder), ["data.txt"])
        self.assertEqual((self.folder / "data.txt").read_bytes(), b"text")
        self.assertEqual(getattr(caught.exception, "__notes__", []), [])

    @unittest.skipUnless(os.name == "nt", "os.rename refuses an existing target on Windows only")
    def test_rename_retries_a_sharing_violation(self):
        real_rename = os.rename
        attempts = []

        def held_twice(source, target):
            attempts.append(target)
            if len(attempts) <= 2:
                raise PermissionError(errno.EACCES, "held by another process")
            real_rename(source, target)
        with mock.patch.object(files.os, "rename", held_twice), \
                mock.patch.object(files.time, "sleep") as sleep:
            lab._write_new_file(self.folder / "data.txt", "text", "ascii")
        self.assertEqual(len(attempts), 3)
        self.assertEqual(sleep.call_args_list, [mock.call(files.FILE_RETRY_PAUSE)] * 2)
        self.assertEqual(folder_names(self.folder), ["data.txt"])
        # About one second in all (docs/16 section 3).
        self.assertEqual((files.FILE_RETRIES, files.FILE_RETRY_PAUSE), (10, 0.1))

    @unittest.skipUnless(os.name == "nt", "os.rename refuses an existing target on Windows only")
    def test_rename_gives_up_after_the_retries(self):
        attempts = []

        def held(source, target):
            attempts.append(target)
            raise PermissionError(errno.EACCES, "held by another process")
        with mock.patch.object(files.os, "rename", held), mock.patch.object(files.time, "sleep") as sleep:
            with self.assertRaises(PermissionError):
                lab._write_new_file(self.folder / "data.txt", "text", "ascii")
        self.assertEqual(len(attempts), files.FILE_RETRIES)
        self.assertEqual(sleep.call_count, files.FILE_RETRIES - 1)
        self.assertEqual(folder_names(self.folder), [])

    def test_link_rename_refuses_an_existing_target(self):
        source, target = self.folder / "source.txt", self.folder / "target.txt"
        source.write_text("new", encoding="ascii")
        files.link_new(source, target, b"new")
        self.assertEqual(folder_names(self.folder), ["target.txt"])
        source.write_text("newer", encoding="ascii")
        with self.assertRaises(FileExistsError):
            files.link_new(source, target, b"newer")
        self.assertEqual(target.read_text(encoding="ascii"), "new")
        self.assertEqual(folder_names(self.folder), ["source.txt", "target.txt"])

    def test_discard_retries_and_reports(self):
        path = self.folder / "held.txt"
        path.write_text("x", encoding="ascii")
        real_unlink = Path.unlink
        attempts = []

        def held_twice(self_path, missing_ok=False):
            attempts.append(self_path)
            if len(attempts) <= 2:
                raise PermissionError(errno.EACCES, "held by another process")
            real_unlink(self_path, missing_ok=missing_ok)
        with mock.patch.object(Path, "unlink", held_twice), mock.patch.object(files.time, "sleep"):
            self.assertTrue(files.discard(path))
        self.assertEqual(len(attempts), 3)
        self.assertFalse(path.exists())
        self.assertTrue(files.discard(path))
        path.write_text("x", encoding="ascii")
        with mock.patch.object(Path, "unlink", side_effect=PermissionError(errno.EACCES, "held")), \
                mock.patch.object(files.time, "sleep"):
            self.assertFalse(files.discard(path))
        with mock.patch.object(Path, "unlink", side_effect=OSError(errno.EIO, "broken")) as unlink, \
                mock.patch.object(files.time, "sleep") as sleep:
            self.assertFalse(files.discard(path))
        # Only a sharing violation is waited out.
        self.assertEqual((unlink.call_count, sleep.call_count), (1, 0))
        self.assertTrue(path.exists())

    @unittest.skipUnless(os.name == "nt", "only Windows refuses to delete an open file")
    def test_held_temporary_file_keeps_the_reason(self):
        # Review 2: another process holding the new file made the removal
        # fail, and its WinError 32 replaced the reason of the failure.
        holders = []

        def check(temporary):
            holders.append(open(temporary, "rb"))
            raise lab.LabReferenceError("check failed")
        try:
            with mock.patch.object(files.time, "sleep"), self.assertRaises(lab.LabReferenceError) as caught:
                lab._write_new_file(self.folder / "data.txt", "text", "ascii", check)
        finally:
            for holder in holders:
                holder.close()
        self.assertEqual(str(caught.exception), "check failed")
        leftover = [name for name in folder_names(self.folder) if is_temporary(name)]
        self.assertEqual(len(leftover), 1)
        self.assertEqual(caught.exception.__notes__,
                         [f"the temporary file {leftover[0]} could not be removed; delete it"])
        self.assertFalse((self.folder / "data.txt").exists())


class CreateFlowTests(unittest.TestCase):
    def setUp(self):
        self.work = tempfile.TemporaryDirectory()
        self.output = Path(self.work.name) / "lab-output"
        self.output.mkdir()
        self.lines = []
        self.tokens = []
        self.processors = synthetic(4)
        self.echo = None

    def tearDown(self):
        self.work.cleanup()

    def collector(self, run_token):
        self.tokens.append(run_token)
        return capture_text(self.processors, run_token if self.echo is None else self.echo)

    def create(self, revisions=None, smbios=None, output=None):
        revisions = [(revision_bytes(MICROCODE), None)] * 4 if revisions is None else revisions
        smbios = (lambda: raw_smbios(type1(), type0(), END)) if smbios is None else smbios
        return lab.create_lab_reference(self.output if output is None else output, KEY_ID,
                                        lab.DEFAULT_PROFILE_ID, self.collector, lambda: revisions,
                                        smbios, self.lines.append)

    def assert_empty_output(self):
        self.assertEqual(sorted(self.output.iterdir()), [])

    def test_creates_key_and_bundle_without_printing_values(self):
        bundle_path, key_path = self.create()
        self.assertEqual((bundle_path.name, key_path.name), (lab.BUNDLE_NAME, lab.KEY_NAME))
        key = load_reference_key(key_path)
        payload = verify_reference_file(bundle_path, key, KEY_ID)
        self.assertEqual(payload["topology"]["logical_processor_count"], 4)
        self.assertEqual(payload["model"]["microcode_revision"], MICROCODE)
        self.assertEqual(len(self.tokens), 1)
        text = "\n".join(self.lines)
        assert_no_values(self, text)
        for value in BIOS:
            self.assertNotIn(value.decode().lower(), text.lower())
        self.assertNotIn(expected_digest(*BIOS), text.lower())
        self.assertNotIn(key.hex(), text.lower())
        self.assertNotIn(self.tokens[0], text.lower())
        self.assertIn("      4 logical processors captured", self.lines)

    def test_run_token_is_fresh_and_checked(self):
        self.create()
        self.create(output=self.output / "second")
        self.assertEqual(len(self.tokens), 2)
        for token in self.tokens:
            self.assertRegex(token, r"^[0-9a-f]{32}$")
        self.assertNotEqual(self.tokens[0], self.tokens[1])
        self.echo = OTHER_RUN
        third = self.output / "third"
        with self.assertRaises(lab.LabReferenceError) as caught:
            self.create(output=third)
        self.assertIn("not the output of this run", str(caught.exception))
        self.assertFalse(third.exists())

    def test_microcode_shapes_and_new_output_folder(self):
        running = revision_bytes(MICROCODE)
        earlier = revision_bytes(OTHER_MICROCODE)
        shapes = [("no-previous", [(running, None)] * 4, MICROCODE),
                  ("unchanged", [(running, running)] * 4, MICROCODE),
                  ("replaced", [(running, earlier), (running, running)] * 2, OTHER_MICROCODE)]
        for note, revisions, expected in shapes:
            with self.subTest(note=note):
                output = self.output / note
                self.assertFalse(output.exists())
                self.lines = []
                bundle_path, key_path = self.create(revisions=revisions, output=output)
                self.assertIn("      " + lab.MICROCODE_NOTES[note], self.lines)
                payload = verify_reference_file(bundle_path, load_reference_key(key_path), KEY_ID)
                self.assertEqual(payload["model"]["microcode_revision"], expected)
                assert_no_values(self, "\n".join(self.lines))

    def test_existing_bundle_refused_before_capture(self):
        (self.output / lab.BUNDLE_NAME).write_text("{}", encoding="utf-8")
        with self.assertRaises(lab.LabReferenceError) as caught:
            self.create()
        # The file is named, not its folder (review W2).
        self.assertEqual(str(caught.exception),
                         "ref-profile.json already exists; move it elsewhere first (nothing is overwritten)")
        self.assertEqual(self.tokens, [])
        self.assertFalse((self.output / lab.KEY_NAME).exists())
        self.assertEqual((self.output / lab.BUNDLE_NAME).read_text(encoding="utf-8"), "{}")

    def test_existing_key_is_used_unchanged(self):
        key_path = self.output / lab.KEY_NAME
        key_path.write_text(TEST_KEY.hex() + "\n", encoding="ascii")
        before = key_path.read_bytes()
        bundle_path, _ = self.create()
        self.assertEqual(key_path.read_bytes(), before)
        verify_reference_file(bundle_path, TEST_KEY, KEY_ID)
        self.assertTrue(any("existing key" in line for line in self.lines))

    def test_invalid_capture_leaves_no_key_or_bundle(self):
        set_register(self.processors, 1, 1, 2, self.processors[1][1][1][2] | (1 << 31))
        with self.assertRaises(lab.LabReferenceError):
            self.create()
        self.assert_empty_output()

    def test_bad_registry_or_smbios_leaves_nothing(self):
        with self.assertRaises(lab.LabReferenceError):
            self.create(revisions=[(revision_bytes(MICROCODE), None)] * 3)
        with self.assertRaises(lab.LabReferenceError):
            self.create(smbios=lambda: raw_smbios(type1(), END))
        self.assert_empty_output()

    def test_malformed_existing_key_refused(self):
        (self.output / lab.KEY_NAME).write_text("not a key\n", encoding="ascii")
        with self.assertRaises(ReferenceProfileError):
            self.create()
        self.assertFalse((self.output / lab.BUNDLE_NAME).exists())

    def test_in_memory_verification_mismatch_writes_nothing(self):
        with mock.patch.object(lab, "verify_reference_bundle", return_value={}):
            with self.assertRaises(lab.LabReferenceError) as caught:
                self.create()
        self.assertIn("signed bundle verification mismatch", str(caught.exception))
        self.assertFalse((self.output / lab.BUNDLE_NAME).exists())

    def test_bundle_failing_verification_from_disk_is_removed(self):
        real = lab.json_text

        def corrupted(bundle):
            return real(dict(bundle, authentication=dict(bundle["authentication"], mac="0" * 64)))
        with mock.patch.object(lab, "json_text", corrupted):
            with self.assertRaises(ReferenceProfileError):
                self.create()
        self.assertEqual(folder_names(self.output), [lab.KEY_NAME])
        self.assertEqual(len(load_reference_key(self.output / lab.KEY_NAME)), 32)
        with mock.patch.object(lab, "verify_reference_file", return_value={}):
            with self.assertRaises(lab.LabReferenceError) as caught:
                self.create()
        self.assertIn("from disk mismatch", str(caught.exception))
        self.assertEqual(folder_names(self.output), [lab.KEY_NAME])

    def test_bundle_is_verified_before_it_gets_its_name(self):
        real = lab.verify_reference_file
        calls = []

        def recording(path, key, key_id):
            calls.append((is_temporary(path) and Path(path).parent == self.output,
                          (self.output / lab.BUNDLE_NAME).exists()))
            return real(path, key, key_id)
        with mock.patch.object(lab, "verify_reference_file", recording):
            bundle_path, _ = self.create()
        self.assertEqual(calls, [(True, False)])
        self.assertTrue(bundle_path.exists())
        self.assertEqual(folder_names(self.output), sorted([lab.BUNDLE_NAME, lab.KEY_NAME]))

    def test_failed_or_interrupted_bundle_write_is_removed(self):
        for error in (OSError(errno.ENOSPC, "No space left on device"), KeyboardInterrupt()):
            with self.subTest(error=type(error).__name__):
                with failing_new_file(lab.BUNDLE_NAME, error), self.assertRaises(type(error)):
                    self.create()
                self.assertEqual(folder_names(self.output), [lab.KEY_NAME])
        with interrupted_creation(lab.BUNDLE_NAME), self.assertRaises(KeyboardInterrupt):
            self.create()
        self.assertEqual(folder_names(self.output), [lab.KEY_NAME])
        bundle_path, _ = self.create()
        self.assertTrue(bundle_path.exists())

    def test_interrupted_key_creation_leaves_nothing(self):
        with interrupted_creation(lab.KEY_NAME), self.assertRaises(KeyboardInterrupt):
            self.create()
        self.assert_empty_output()
        self.create()
        self.assertEqual(folder_names(self.output), sorted([lab.BUNDLE_NAME, lab.KEY_NAME]))

    def test_bundle_of_another_writer_is_not_touched(self):
        foreign = self.output / lab.BUNDLE_NAME

        def smbios_while_another_writer_runs():
            foreign.write_text("foreign", encoding="utf-8")
            return raw_smbios(type1(), type0(), END)
        with self.assertRaises(lab.LabReferenceError) as caught:
            self.create(smbios=smbios_while_another_writer_runs)
        self.assertEqual(str(caught.exception), f"{lab.BUNDLE_NAME} already exists; nothing was replaced")
        self.assertEqual(foreign.read_text(encoding="utf-8"), "foreign")
        self.assertEqual(folder_names(self.output), sorted([lab.BUNDLE_NAME, lab.KEY_NAME]))


def forbidden(*args, **kwargs):
    raise AssertionError("a host provider was called")


def pass_providers():
    return (lambda token: capture_text(synthetic(4), token),
            lambda: [(revision_bytes(MICROCODE), None)] * 4,
            lambda: raw_smbios(type1(), type0(), END))


def child_main(case, output_dir):
    """main() for MainProcessTests, in a child process whose stdout and
    stderr share one pipe: synthetic providers inside the host sandbox."""
    collector, revisions, smbios = pass_providers()
    patches = []
    if case == "registry":
        revisions = lambda: [(revision_bytes(MICROCODE), None)] * 3
    elif case == "interrupt":
        def smbios():
            raise KeyboardInterrupt
    elif case == "disk":
        patches.append(mock.patch.object(lab, "verify_reference_file", return_value={}))
    elif case != "pass":
        raise ValueError(case)
    with contextlib.ExitStack() as stack:
        stack.enter_context(host_sandbox())
        for patch in patches:
            stack.enter_context(patch)
        stack.enter_context(mock.patch.object(lab, "build_and_run_collector", collector))
        stack.enter_context(mock.patch.object(lab, "read_registry_revisions", revisions))
        stack.enter_context(mock.patch.object(lab, "read_smbios_table", smbios))
        stack.enter_context(mock.patch.object(lab, "_is_windows", return_value=True))
        return lab.main(["--output-dir", output_dir])


class BrokenStdout(io.StringIO):
    def flush(self):
        raise OSError(errno.EPIPE, "Broken pipe")


class MainTests(unittest.TestCase):
    def setUp(self):
        self.work = tempfile.TemporaryDirectory()
        self.output = Path(self.work.name) / "lab-output"

    def tearDown(self):
        self.work.cleanup()

    def run_main(self, argv, collector=forbidden, revisions=forbidden, smbios=forbidden, windows=True,
                 stdout=None):
        stdout, stderr = io.StringIO() if stdout is None else stdout, io.StringIO()
        with host_sandbox(), \
                mock.patch.object(lab, "build_and_run_collector", collector), \
                mock.patch.object(lab, "read_registry_revisions", revisions), \
                mock.patch.object(lab, "read_smbios_table", smbios), \
                mock.patch.object(lab, "_is_windows", return_value=windows), \
                contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            try:
                code = lab.main(argv)
            except KeyboardInterrupt:
                # Reported as a failure here, not as an interrupt of the run.
                self.fail("KeyboardInterrupt escaped main()")
        return code, stdout.getvalue(), stderr.getvalue()

    def test_sandbox_blocks_the_host(self):
        with host_sandbox():
            self.assertIsNone(lab.find_clang())
            with self.assertRaises(lab.LabReferenceError) as caught:
                lab.build_and_run_collector(RUN)
            self.assertIn("clang was not found", str(caught.exception))
            for reader in (lab.read_registry_revisions, lab.read_smbios_table,
                           lambda: subprocess.run(["clang"]), lambda: subprocess.Popen(["clang"]),
                           lambda: ctypes.windll.kernel32):
                with self.assertRaises(HostAccess):
                    reader()

    def test_help_calls_no_provider(self):
        with self.assertRaises(SystemExit) as caught:
            self.run_main(["--help"])
        self.assertEqual(caught.exception.code, 0)

    def test_pass(self):
        collector, revisions, smbios = pass_providers()
        code, stdout, stderr = self.run_main(["--output-dir", str(self.output)], collector=collector,
                                             revisions=revisions, smbios=smbios)
        self.assertEqual(code, 0)
        self.assertEqual(stdout.splitlines()[-1],
                         "[PASS] lab CPU reference v2 created and verified: ref-profile.json "
                         "(signed with key-id lab-ref-signer-v1; key in ref-signing.hex)")
        self.assertEqual(stderr, "")
        assert_no_values(self, stdout)
        payload = verify_reference_file(self.output / lab.BUNDLE_NAME,
                                        load_reference_key(self.output / lab.KEY_NAME),
                                        lab.DEFAULT_KEY_ID)
        self.assertEqual(payload["model"]["profile_id"], lab.DEFAULT_PROFILE_ID)

    def test_every_failure_ends_in_a_fail_line(self):
        noted = lab.LabReferenceError("capture: reason")
        noted.add_note("the temporary file .x.tmp could not be removed; delete it")
        noted_interrupt = KeyboardInterrupt()
        noted_interrupt.add_note("the temporary file .y.tmp could not be removed; delete it")
        # An interrupt during a cleanup carries its own leftover's note; the
        # failure it replaced, with its note, is its context (final review
        # FC-2): the line names both.
        chained_interrupt = KeyboardInterrupt()
        chained_interrupt.add_note("the temporary file .z.tmp could not be removed; delete it")
        chained_interrupt.__context__ = noted
        cases = [(lab.LabReferenceError("capture: reason"), "[FAIL] capture: reason"),
                 (ReferenceProfileError("profile: reason"), "[FAIL] profile: reason"),
                 (ProfileError("json: reason"), "[FAIL] json: reason"),
                 (OSError("disk: reason"), "[FAIL] disk: reason"),
                 (OSError(errno.ENOENT, "No such file or directory",
                          str(Path(self.work.name) / "lab-output" / "ref-profile.json")),
                  "[FAIL] [Errno 2] No such file or directory: 'ref-profile.json'"),
                 (KeyboardInterrupt(), "[FAIL] " + lab.INTERRUPTED),
                 (noted, "[FAIL] capture: reason; the temporary file .x.tmp could not be removed; "
                         "delete it"),
                 (noted_interrupt, "[FAIL] " + lab.INTERRUPTED + "; the temporary file .y.tmp could "
                                   "not be removed; delete it"),
                 (chained_interrupt, "[FAIL] " + lab.INTERRUPTED + "; the temporary file .z.tmp could "
                                     "not be removed; delete it; the temporary file .x.tmp could not be "
                                     "removed; delete it")]
        for error, line in cases:
            with self.subTest(error=type(error).__name__, line=line):
                def collector(token, error=error):
                    raise error
                code, stdout, stderr = self.run_main(["--output-dir", str(self.output)],
                                                     collector=collector)
                self.assertEqual(code, 2)
                self.assertEqual(stderr.splitlines(), [line])
                self.assertNotIn("[PASS]", stdout)

    def test_a_blocked_build_ends_in_its_own_text(self):
        # Final review FT-4 through main (fix review FX-T-9): an OSError
        # without a file name from the build, such as a program that policy
        # or an antivirus blocks, ends in its own text, not in the message
        # about the temporary folder. The real build_and_run_collector runs,
        # with clang and the build replaced; its temporary folder is real.
        blocked = PermissionError(errno.EACCES, "This program is blocked by group policy (simulated)")

        def build(*arguments, **keywords):
            raise blocked
        with mock.patch.object(lab, "find_clang", return_value="clang-path"), \
                mock.patch.object(lab, "build_collector", build):
            code, stdout, stderr = self.run_main(["--output-dir", str(self.output)],
                                                 collector=lab.build_and_run_collector)
        self.assertEqual((code, stderr), (2, f"[FAIL] {blocked}\n"))
        self.assertNotIn("[PASS]", stdout)

    def test_fail_line_names_files_not_folders(self):
        # Review W2: an OSError's own text carries the whole path, and the
        # folder can hold the account name; the [FAIL] line names only the
        # last part of the path.
        blocker = Path(self.work.name) / "blocked"
        blocker.write_text("a file where a folder should be", encoding="utf-8")
        collector, revisions, smbios = pass_providers()
        code, stdout, stderr = self.run_main(["--output-dir", str(blocker / "lab-output")],
                                             collector=collector, revisions=revisions, smbios=smbios)
        self.assertEqual(code, 2)
        self.assertRegex(stderr, r"\A\[FAIL\] \[(WinError|Errno) \d+\] .+: '(blocked|lab-output)'\n\Z")
        self.assertNotIn(Path(self.work.name).name, stdout + stderr)
        self.assertEqual(folder_names(self.work.name), ["blocked"])

    def test_no_usable_temporary_folder_is_named_by_what_failed(self):
        # Re-review RW-3 through main: tempfile's own text, which lists the
        # folders it tried, never reaches the [FAIL] line.
        tried = FileNotFoundError(errno.ENOENT, "No usable temporary directory found in "
                                                f"[{str(Path(self.work.name) / 'absent')!r}]")
        with mock.patch.object(lab, "find_clang", return_value="clang-path"), \
                mock.patch.object(lab.tempfile, "TemporaryDirectory", side_effect=tried):
            code, stdout, stderr = self.run_main(["--output-dir", str(self.output)],
                                                 collector=lab.build_and_run_collector)
        self.assertEqual((code, stderr), (2, "[FAIL] no usable temporary folder for the collector build\n"))
        self.assertNotIn(Path(self.work.name).name, stdout + stderr)
        self.assertFalse(self.output.exists())

    def test_interrupt_message(self):
        self.assertEqual(lab.INTERRUPTED,
                         "interrupted; ref-profile.json and ref-signing.hex are only ever created complete")

    def test_fail_line_despite_a_broken_stdout(self):
        def collector(token):
            raise lab.LabReferenceError("capture: reason")
        real_open, opened = os.open, []

        def spy(path, *arguments, **keywords):
            if path == os.devnull:
                opened.append(path)
            return real_open(path, *arguments, **keywords)
        # A stdout without a file descriptor, as this one, gets no null
        # device opened for it (fix review FX-C-2).
        with mock.patch.object(lab.os, "open", spy):
            code, _, stderr = self.run_main(["--output-dir", str(self.output)], collector=collector,
                                            stdout=BrokenStdout())
        self.assertEqual(code, 2)
        self.assertEqual(stderr, "[FAIL] capture: reason\n")
        self.assertEqual(opened, [])

    def test_a_stdout_without_a_reader_is_pointed_at_the_null_device(self):
        # Fix review FX-C-2, FX-T-3: when stdout cannot be flushed, _fail
        # points its file descriptor at the null device, so that the flush
        # at the exit does not fail again. stdout here is a pipe whose read
        # end is closed; this process's own stdout is not touched.
        # The null device's own descriptor is closed again once stdout
        # points at it: a caller in this process, such as this test run,
        # keeps no descriptor (writer review FY-T-3).
        def collector(token):
            print("a line that no reader gets")  # buffered until _fail flushes it
            raise lab.LabReferenceError("capture: reason")
        real_open, real_close, opened, closed = os.open, os.close, [], []

        def open_spy(path, *arguments, **keywords):
            descriptor = real_open(path, *arguments, **keywords)
            if path == os.devnull:
                opened.append(descriptor)
            return descriptor

        def close_spy(descriptor):
            closed.append(descriptor)
            return real_close(descriptor)
        stderr = io.StringIO()
        read_end, write_end = os.pipe()
        os.close(read_end)
        with open(write_end, "w", encoding="utf-8") as stdout:
            with host_sandbox(), mock.patch.object(lab, "build_and_run_collector", collector), \
                    mock.patch.object(lab, "_is_windows", return_value=True), \
                    mock.patch.object(os, "open", open_spy), mock.patch.object(os, "close", close_spy), \
                    contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                code = lab.main(["--output-dir", str(self.output)])
            stdout.write("a line after the [FAIL] line\n")
            stdout.flush()  # to the null device: it no longer fails
        self.assertEqual((code, stderr.getvalue()), (2, "[FAIL] capture: reason\n"))
        self.assertEqual(len(opened), 1, opened)
        self.assertIn(opened[0], closed)

    def test_platform_check(self):
        self.assertEqual(lab._is_windows(), os.name == "nt")

    def test_refused_off_windows(self):
        code, _, stderr = self.run_main(["--output-dir", str(self.output)], windows=False)
        self.assertEqual(code, 2)
        self.assertEqual(stderr, "[FAIL] run this on the Windows lab PC itself\n")
        self.assertFalse(self.output.exists())

    def test_cli_help_runs_nothing(self):
        # PATH is empty, so even a run that ignored --help would stop at its
        # first step (no clang), before CPUID, the registry or SMBIOS.
        env = dict(os.environ, PATH="")
        result = subprocess.run([sys.executable, "-I", str(TOOL_PATH), "--help",
                                 "--output-dir", str(self.output)],
                                text=True, encoding="utf-8", capture_output=True, stdin=subprocess.DEVNULL,
                                timeout=120, check=False, env=env)
        self.assertEqual(result.returncode, 0)
        self.assertIn("Owner-run", result.stdout)
        self.assertFalse(self.output.exists())

    def test_cli_interrupt_outside_main_is_one_fail_line(self):
        # Final review FC-1, with --help only and PATH empty as above: a
        # Ctrl+C while the tool loads or parses its arguments, or once
        # argparse wrote the help, ends in one [FAIL] line and exit 2 (the
        # tool's _interrupted hook, WR22), not in a traceback whose frames
        # name the folders of the tool and of Python. Any other uncaught
        # error still ends in a traceback.
        # The child's output is read as the CPU tool's run_probe reads it
        # (fix review FX-T-2, FX-T-7), and the probe's options set up the
        # hook's own failures (FX-C-2, FX-C-3, FX-T-3).
        env = dict(os.environ, PATH="", NO_COLOR="1")

        def probe(point, merged=False, from_c=False, options=(), stdout=subprocess.PIPE):
            start = [sys.executable, "-I", "-c", PROBE_FROM_C] if from_c else [sys.executable, "-I"]
            return subprocess.run([*start, str(PROBE_PATH), *options, point, str(TOOL_PATH), "--help",
                                   "--output-dir", str(self.output)],
                                  text=True, encoding="utf-8", errors="backslashreplace", stdin=subprocess.DEVNULL,
                                  stdout=stdout, stderr=subprocess.STDOUT if merged else subprocess.PIPE,
                                  timeout=120, check=False, env=env)
        result = probe("none")
        self.assertEqual((result.returncode, result.stderr), (0, ""))
        help_text = result.stdout
        self.assertIn("Owner-run", help_text)
        # argparse is the tool's first standard-library import: the hook is
        # in place before it (FX-T-1).
        for point in ("import:argparse", "import:lapisid_files", "import:lapisid_reference_profiles",
                      "call:parse_args"):
            with self.subTest(point=point):
                result = probe(point)
                self.assertEqual((result.returncode, result.stdout, result.stderr),
                                 (2, "", "[FAIL] interrupted\n"))
        result = probe("creturn:_print_message.write")
        self.assertEqual((result.returncode, result.stdout, result.stderr), (2, help_text, "[FAIL] interrupted\n"))
        result = probe("creturn:_print_message.write", merged=True)
        self.assertEqual((result.returncode, result.stdout), (2, help_text + "[FAIL] interrupted\n"))
        # Started from python -c, Python does not flush stdout first; the
        # hook does (run 33i, H4).
        result = probe("creturn:_print_message.write", merged=True, from_c=True)
        self.assertEqual((result.returncode, result.stdout), (2, help_text + "[FAIL] interrupted\n"))
        result = probe("error:parse_args")
        self.assertEqual((result.returncode, result.stdout), (1, ""))
        self.assertTrue(result.stderr.startswith("Traceback (most recent call last):"), result.stderr)
        self.assertTrue(result.stderr.endswith("RuntimeError: simulated error, not an interrupt\n"), result.stderr)
        self.assertNotIn("[FAIL]", result.stderr)
        # The hook's own steps can fail: stdout is None; a second Ctrl+C
        # stops the flush, the fileno() after a failed flush, the reading of
        # the notes or the print of the line; or the reader of stdout is
        # gone. Each run still ends in exit 2 with no traceback; only an
        # interrupt in the print loses the line (writer review FY-C-2,
        # FY-T-1). The runs at parse_args come before anything is printed,
        # so --fileno-interrupts there only reaches the redirect; the runs at
        # the end, with the help text buffered, show what Python's exit does
        # next (writer review WZ-C-1, WZ-T-1).
        for option, line in HOOK_FAULTS:
            with self.subTest(option=option):
                result = probe("call:parse_args", options=(option,))
                self.assertEqual((result.returncode, result.stdout, result.stderr), (2, "", line))
        read_end, write_end = os.pipe()
        os.close(read_end)
        try:
            result = probe("creturn:_print_message.write", stdout=write_end)
        finally:
            os.close(write_end)
        self.assertEqual((result.returncode, result.stderr), (2, "[FAIL] interrupted\n"))
        # With a fault option the probe wraps sys.stdout, whose write is then
        # Python code, so the first Ctrl+C comes as argparse's exit starts,
        # once the help text is buffered.
        read_end, write_end = os.pipe()
        os.close(read_end)
        try:
            result = probe("call:exit", options=("--fileno-interrupts",), stdout=write_end)
        finally:
            os.close(write_end)
        self.assertEqual((result.returncode, result.stderr), (2, "[FAIL] interrupted\n"))
        result = probe("call:exit", options=("--flush-interrupts",))
        self.assertEqual((result.returncode, result.stdout, result.stderr), (2, help_text, "[FAIL] interrupted\n"))
        self.assertFalse(self.output.exists())


class MainProcessTests(unittest.TestCase):
    """main() in a child process with stdout and stderr on one pipe, where
    Python buffers stdout: the closing [PASS] or [FAIL] line must still be
    the last line (review 2)."""

    CHILD = ("import sys; sys.path.insert(0, sys.argv[1]); import test_lab_reference as t; "
             "sys.exit(t.child_main(sys.argv[2], sys.argv[3]))")

    def run_child(self, case):
        with tempfile.TemporaryDirectory() as work:
            output = Path(work) / "lab-output"
            result = subprocess.run([sys.executable, "-I", "-c", self.CHILD, str(Path(__file__).parent),
                                     case, str(output)],
                                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT, text=True, encoding="utf-8",
                                    env=dict(os.environ, PATH=""), timeout=120, check=False)
            names = folder_names(output) if output.exists() else []
        assert_no_values(self, result.stdout)
        return result.returncode, result.stdout.splitlines(), names

    def assert_order(self, lines, step, last):
        self.assertTrue(lines[-1].startswith(last), lines)
        self.assertIn(step, [line[:len(step)] for line in lines[:-1]], lines)

    def test_pass_ends_the_output(self):
        code, lines, names = self.run_child("pass")
        self.assertEqual(code, 0)
        self.assert_order(lines, "[5/5]", "[PASS] ")
        self.assertEqual(names, sorted([lab.BUNDLE_NAME, lab.KEY_NAME]))

    def test_fail_ends_the_output(self):
        cases = [("registry", "[2/5]", "[FAIL] Update Revision: the registry lists a different number", []),
                 ("interrupt", "[2/5]", "[FAIL] " + lab.INTERRUPTED, []),
                 ("disk", "[5/5]", "[FAIL] bundle verification from disk mismatch", [lab.KEY_NAME])]
        for case, step, last, expected_names in cases:
            with self.subTest(case=case):
                code, lines, names = self.run_child(case)
                self.assertEqual(code, 2)
                self.assert_order(lines, step, last)
                self.assertEqual(lines.count(lines[-1]), 1)
                self.assertEqual(names, expected_names)


class FakeKey:
    def __init__(self, subkeys=(), values=None):
        self.subkeys = list(subkeys)
        self.values = values or {}

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def fake_winreg(processors, open_error=None):
    """A winreg stand-in: processors maps subkey names to {value: (data, kind)}."""
    module = types.SimpleNamespace(HKEY_LOCAL_MACHINE=object(), REG_BINARY=3, REG_DWORD=4, opened=0)
    root = FakeKey(subkeys=processors)

    def open_key(parent, name):
        module.opened += 1
        if open_error is not None:
            raise open_error
        if parent is module.HKEY_LOCAL_MACHINE:
            if name != lab.CENTRAL_PROCESSOR_KEY:
                raise FileNotFoundError(name)
            return root
        return FakeKey(values=processors[name])

    def query_value(key, name):
        if name not in key.values:
            raise FileNotFoundError(name)
        return key.values[name]

    module.OpenKey = open_key
    module.QueryInfoKey = lambda key: (len(key.subkeys), 0, 0)
    module.EnumKey = lambda key, index: key.subkeys[index]
    module.QueryValueEx = query_value
    return module


class FakeFirmwareTable:
    """GetSystemFirmwareTable for 'RSMB' table 0 only; written overrides the
    count of the second call."""

    def __init__(self, table, written=None):
        self.table = table
        self.written = written

    def __call__(self, provider, table_id, buffer, size):
        if provider != 0x52534D42 or table_id != 0:
            return 0
        if buffer is None:
            return len(self.table)
        ctypes.memmove(buffer, self.table, min(size, len(self.table)))
        return len(self.table) if self.written is None else self.written


class HostReaderTests(unittest.TestCase):
    def read_registry(self, processors, open_error=None):
        fake = fake_winreg(processors, open_error)
        try:
            with mock.patch.dict(sys.modules, {"winreg": fake}):
                return lab.read_registry_revisions()
        finally:
            self.assertGreater(fake.opened, 0, "the fake registry was not used")

    def assert_registry_refused(self, processors, reason, open_error=None):
        with self.assertRaises(lab.LabReferenceError) as caught:
            self.read_registry(processors, open_error)
        self.assertIn(reason, str(caught.exception))

    def test_processor_index(self):
        self.assertEqual([lab._processor_index(name) for name in ("0", "7", "15")], [0, 7, 15])
        for name in ("01", "", "a", "-1", "1a", " 1"):
            with self.assertRaises(lab.LabReferenceError):
                lab._processor_index(name)

    def test_registry_values(self):
        binary = 3
        running, earlier = revision_bytes(MICROCODE), revision_bytes(OTHER_MICROCODE)
        entries = self.read_registry({
            "1": {"Update Revision": (running, binary), "Previous Update Revision": (earlier, binary)},
            "0": {"Update Revision": (running, binary)},
            "2": {"Update Revision": (running, binary), "Previous Update Revision": (None, binary)},
        })
        # Compared without a diff: a reader that reached the live registry
        # must not print its values.
        self.assertTrue(entries == [(running, None), (running, earlier), (running, None)],
                        "not the fake registry's values")

    def test_registry_refusals(self):
        binary, dword = 3, 4
        good = {"Update Revision": (revision_bytes(MICROCODE), binary)}
        self.assert_registry_refused({"0": good, "1": good, "3": good}, "not 0..N-1")
        self.assert_registry_refused({"0": good, "01": good}, "unexpected CentralProcessor subkey")
        self.assert_registry_refused({"0": {"Update Revision": (MICROCODE, dword)}},
                                     "not a binary value with data")
        # winreg returns None for an empty binary value.
        self.assert_registry_refused({"0": {"Update Revision": (None, binary)}},
                                     "not a binary value with data")
        self.assert_registry_refused({"0": dict(good, **{"Previous Update Revision": (MICROCODE, dword)})},
                                     "Previous Update Revision: not a binary value")
        # winreg hands REG_NONE (and unknown types) back as bytes: only the
        # type check refuses them.
        reg_none = 0
        self.assert_registry_refused({"0": {"Update Revision": (revision_bytes(MICROCODE), reg_none)}},
                                     "not a binary value with data")
        self.assert_registry_refused(
            {"0": dict(good, **{"Previous Update Revision": (revision_bytes(OTHER_MICROCODE), reg_none)})},
            "Previous Update Revision: not a binary value")
        self.assert_registry_refused({"0": {}}, "cannot be read")
        self.assert_registry_refused({"0": good}, "cannot be read", PermissionError("denied"))

    def test_smbios_reader(self):
        table = raw_smbios(type1(), type0(), END)

        def read(firmware_table):
            # Both ways of loading kernel32 get the fake.
            kernel32 = types.SimpleNamespace(GetSystemFirmwareTable=firmware_table)
            with mock.patch.object(ctypes, "WinDLL", lambda *args, **kwargs: kernel32, create=True), \
                    mock.patch.object(ctypes, "windll", types.SimpleNamespace(kernel32=kernel32), create=True):
                return lab.read_smbios_table()
        # Compared without a diff: a reader that reached the real table must
        # not print it.
        self.assertTrue(read(FakeFirmwareTable(table)) == table, "the fake table was not returned")
        for firmware_table, reason in ((FakeFirmwareTable(b""), "not available"),
                                       (FakeFirmwareTable(table, written=0), "cannot be read"),
                                       (FakeFirmwareTable(table, written=len(table) + 1), "cannot be read")):
            with self.assertRaises(lab.LabReferenceError) as caught:
                read(firmware_table)
            self.assertIn(reason, str(caught.exception))


class RunnerTests(unittest.TestCase):
    """The collector runner with subprocess replaced: arguments and relays."""

    def setUp(self):
        self.calls = []
        self.result = subprocess.CompletedProcess([], 0, stdout="output", stderr="")

    def fake_run(self, args, **kwargs):
        self.calls.append((args, kwargs))
        return self.result

    def test_run_arguments(self):
        program = Path(tempfile.gettempdir()) / "capture.exe"
        with mock.patch.object(lab.subprocess, "run", self.fake_run):
            self.assertEqual(lab.run_collector_program(program, RUN), "output")
        args, kwargs = self.calls[0]
        self.assertEqual(args, [str(program)])
        self.assertTrue(kwargs["capture_output"])
        self.assertEqual(kwargs["timeout"], lab.COLLECTOR_TIMEOUT)
        self.assertEqual(kwargs["env"][lab.RUN_TOKEN_ENV], RUN)
        self.assertEqual(kwargs["cwd"], program.parent)

    def test_build_arguments(self):
        program = Path(tempfile.gettempdir()) / "capture.exe"
        with mock.patch.object(lab.subprocess, "run", self.fake_run):
            lab.build_collector("clang-path", program, FAKE)
        args, kwargs = self.calls[0]
        self.assertEqual(args, ["clang-path", *lab.COLLECTOR_FLAGS, *FAKE, str(lab.COLLECTOR_SOURCE),
                                "-o", str(program)])
        self.assertTrue(kwargs["capture_output"])
        self.assertEqual(kwargs["cwd"], program.parent)

    def test_failure_relays(self):
        program = Path(tempfile.gettempdir()) / "capture.exe"
        cases = [("noise\n[FAIL] could not run on a logical processor\n",
                  "CPUID collector: could not run on a logical processor"),
                 ("something else\n", "CPUID collector: unknown error"),
                 ("", "CPUID collector: unknown error")]
        for stderr, message in cases:
            self.result = subprocess.CompletedProcess([], 2, stdout="partial", stderr=stderr)
            with mock.patch.object(lab.subprocess, "run", self.fake_run):
                with self.assertRaises(lab.LabReferenceError) as caught:
                    lab.run_collector_program(program, RUN)
            self.assertEqual(str(caught.exception), message)
        self.result = subprocess.CompletedProcess([], 1, stdout="", stderr="x.c:1:1: error: boom\n")
        with mock.patch.object(lab.subprocess, "run", self.fake_run):
            with self.assertRaises(lab.LabReferenceError) as caught:
                lab.build_collector("clang-path", program)
        self.assertEqual(str(caught.exception),
                         "could not build the CPUID collector with clang: x.c:1:1: error: boom")
        # A compiler line names the source, the program and the build folder
        # by their last part or a placeholder: a folder can hold the account
        # name (review W2).
        line = f"{lab.COLLECTOR_SOURCE}:12:3: error: cannot write {program} in {program.parent}\n"
        self.result = subprocess.CompletedProcess([], 1, stdout="", stderr=line)
        with mock.patch.object(lab.subprocess, "run", self.fake_run):
            with self.assertRaises(lab.LabReferenceError) as caught:
                lab.build_collector("clang-path", program)
        self.assertEqual(str(caught.exception),
                         "could not build the CPUID collector with clang: lapisid_cpu_capture.c:12:3: error: "
                         "cannot write capture.exe in <build folder>")

    def test_timeout_and_missing_clang(self):
        def timeout(args, **kwargs):
            raise subprocess.TimeoutExpired(args, kwargs.get("timeout"))
        with mock.patch.object(lab.subprocess, "run", timeout):
            with self.assertRaises(lab.LabReferenceError) as caught:
                lab.run_collector_program(Path("capture.exe"), RUN)
        self.assertIn("did not finish in time", str(caught.exception))
        with mock.patch.object(lab, "find_clang", return_value=None):
            with self.assertRaises(lab.LabReferenceError) as caught:
                lab.build_and_run_collector(RUN, FAKE)
        self.assertIn("clang was not found", str(caught.exception))

    def test_find_clang_ignores_the_working_folder(self):
        name = "clang.exe" if os.name == "nt" else "clang"
        with tempfile.TemporaryDirectory() as work:
            planted = Path(work) / "planted"
            toolchain = Path(work) / "tool chain"
            planted.mkdir()
            toolchain.mkdir()
            (planted / name).write_bytes(b"")
            (toolchain / name).write_bytes(b"")
            searches = [
                (os.pathsep.join([".", "planted", f'"{toolchain}"']), str(toolchain / name)),
                (os.pathsep.join(["", str(toolchain)]), str(toolchain / name)),
                (".", None),
                ("", None),
            ]
            with contextlib.chdir(planted):
                for path, expected in searches:
                    with self.subTest(path=path), mock.patch.dict(os.environ, {"PATH": path}):
                        self.assertEqual(lab.find_clang(), expected)

    # Re-review RW-2: the build's and the run's output is read as UTF-8,
    # which LLVM writes to a pipe, with what does not decode replaced, and
    # the compiler's own temporary files go to the build folder.
    # The inherited TMP, TEMP and TMPDIR name another folder: gettempdir()
    # is the first of TMPDIR, TEMP and TMP that is set, so with the program
    # in gettempdir() a build that left that one name as inherited passed
    # (run 33g, G13: TMPDIR, set in the gates and the mutation runs).
    def test_output_is_read_as_utf8_and_temporary_files_stay_in_the_build_folder(self):
        moved = ("TMP", "TEMP", "TMPDIR")
        program = Path(tempfile.gettempdir()) / "build" / "capture.exe"
        inherited = dict.fromkeys(moved, str(Path(tempfile.gettempdir()) / "inherited"))
        with mock.patch.dict(os.environ, inherited), mock.patch.object(lab.subprocess, "run", self.fake_run):
            lab.build_collector("clang-path", program, FAKE)
            lab.run_collector_program(program, RUN)
            environment = dict(os.environ)
        (_, build), (_, run) = self.calls
        for kwargs in (build, run):
            self.assertEqual((kwargs["encoding"], kwargs["errors"], kwargs["check"]), ("utf-8", "replace", False))
        self.assertEqual({name: build["env"][name] for name in moved}, dict.fromkeys(moved, str(program.parent)))
        self.assertEqual({name: value for name, value in build["env"].items() if name not in moved},
                         {name: value for name, value in environment.items() if name not in moved})

    # A child that writes these bytes stands in for clang and the collector;
    # subprocess.run gets the tool's own keyword arguments, so the tool's
    # decoding runs for real.
    CHILD = ("import sys; sys.stdout.buffer.write(bytes.fromhex(sys.argv[1])); "
             "sys.stderr.buffer.write(bytes.fromhex(sys.argv[2])); sys.exit(int(sys.argv[3]))")

    def child_writes(self, stdout=b"", stderr=b"", code=1):
        real_run = subprocess.run

        def run(args, **kwargs):
            self.calls.append((args, kwargs))
            return real_run([sys.executable, "-I", "-c", self.CHILD, stdout.hex(), stderr.hex(), str(code)],
                            **kwargs)
        return mock.patch.object(lab.subprocess, "run", run)

    def test_compiler_output_in_any_encoding_ends_in_a_fail_line(self):
        # With the ANSI code page (cp1252), 'Ł' (UTF-8 C5 81) stopped
        # subprocess's reader thread with a traceback and left stderr None;
        # 'é' turned into mojibake that the source's redaction missed.
        program = Path(tempfile.gettempdir()) / "capture.exe"
        for account in ("Jos\u00e9", "\u0141ukasz"):
            source = Path(tempfile.gettempdir()) / account / "lapisid_cpu_capture.c"
            with self.subTest(account=account), mock.patch.object(lab, "COLLECTOR_SOURCE", source), \
                    self.child_writes(stderr=f"{source}:12:3: error: boom\n".encode("utf-8")):
                with self.assertRaises(lab.LabReferenceError) as caught:
                    lab.build_collector("clang-path", program)
                self.assertEqual(str(caught.exception),
                                 "could not build the CPUID collector with clang: "
                                 "lapisid_cpu_capture.c:12:3: error: boom")
        with self.child_writes(stderr=b"x.c:1:1: error: \x81\xff boom\n"):
            with self.assertRaises(lab.LabReferenceError) as caught:
                lab.build_collector("clang-path", program)
        self.assertEqual(str(caught.exception),
                         "could not build the CPUID collector with clang: x.c:1:1: error: \ufffd\ufffd boom")
        with self.child_writes(stdout=b'{"x": "\x81"}', code=0):
            self.assertEqual(lab.run_collector_program(program, RUN), '{"x": "\ufffd"}')
        with self.child_writes(stderr=b"\x81\xff\n[FAIL] could not run on a logical processor\n", code=2):
            with self.assertRaises(lab.LabReferenceError) as caught:
                lab.run_collector_program(program, RUN)
        self.assertEqual(str(caught.exception), "CPUID collector: could not run on a logical processor")

    def test_build_line_without_the_home_folder(self):
        # A path outside the build folder, such as a toolchain installed for
        # one user, loses the home folder, in any case and with either
        # separator. The home folders here are made-up ones; an account
        # name can hold characters that a regular expression reads as its
        # own, such as . ( ) $ ^ { } (final review FT-2).
        program = Path(tempfile.gettempdir()) / "capture.exe"
        for account in ("Some One", "J.Doe (Work)", "svc$", "a^b{2}"):
            with self.subTest(account=account):
                home = Path(Path(tempfile.gettempdir()).anchor) / "Users" / account
                swapped = str(home).translate(str.maketrans("\\/", "/\\")).upper()
                line = (f"{home}{os.sep}llvm{os.sep}bin{os.sep}ld.lld: error: could not open "
                        f"'{swapped}/AppData/Local/Temp/lapisid_cpu_capture-1a2b3c.o'\n")
                self.result = subprocess.CompletedProcess([], 1, stdout="", stderr=line)
                with mock.patch.object(lab.Path, "home", return_value=home), \
                        mock.patch.object(lab.subprocess, "run", self.fake_run):
                    with self.assertRaises(lab.LabReferenceError) as caught:
                        lab.build_collector("clang-path", program)
                self.assertEqual(str(caught.exception),
                                 f"could not build the CPUID collector with clang: <home>{os.sep}llvm{os.sep}"
                                 f"bin{os.sep}ld.lld: error: could not open "
                                 "'<home>/AppData/Local/Temp/lapisid_cpu_capture-1a2b3c.o'")

    def test_a_long_line_is_cut_once_the_home_folder_is_replaced(self):
        # Final review FT-5: the line is cut to 300 characters only after
        # the home folder is replaced; cut first, a home folder across the
        # cut no longer matches and the start of the account name shows.
        # This line puts the made-up home folder across character 300,
        # whatever the depth of the temporary folder.
        program = Path(tempfile.gettempdir()) / "capture.exe"
        home = Path(Path(tempfile.gettempdir()).anchor) / "Users" / "Some One"
        prefix = "x.c:1:1: error: " + "y" * (290 - len("x.c:1:1: error: "))
        self.assertLess(len(prefix), 300)
        self.assertGreater(len(prefix) + len(str(home)), 300)
        self.result = subprocess.CompletedProcess([], 1, stdout="",
                                                  stderr=f"{prefix}{home}{os.sep}lib{os.sep}z.o\n")
        with mock.patch.object(lab.Path, "home", return_value=home), \
                mock.patch.object(lab.subprocess, "run", self.fake_run):
            with self.assertRaises(lab.LabReferenceError) as caught:
                lab.build_collector("clang-path", program)
        self.assertEqual(str(caught.exception), "could not build the CPUID collector with clang: "
                         + f"{prefix}<home>{os.sep}lib{os.sep}z.o"[:300])
        self.assertIn("<home>", str(caught.exception))
        self.assertNotIn("Some", str(caught.exception))

    def test_no_home_pattern_without_a_home_folder(self):
        # Path.home fails where no home is known; a root as the home would
        # match the start of every path.
        line = f"x.c:1:1: error: cannot open {Path(Path(tempfile.gettempdir()).anchor) / 'Users' / 'x.o'}"
        program = Path(tempfile.gettempdir()) / "capture.exe"
        for outcome in (RuntimeError("no home"), KeyError("HOME"), OSError(errno.ENOENT, "gone"),
                        Path(Path(tempfile.gettempdir()).anchor)):
            if isinstance(outcome, BaseException):
                home = mock.patch.object(lab.Path, "home", side_effect=outcome)
            else:
                home = mock.patch.object(lab.Path, "home", return_value=outcome)
            with self.subTest(outcome=outcome), home:
                self.assertIsNone(lab._home_pattern())
                self.assertEqual(lab.redact_build_line(line, program), line)

    # Re-review RW-3: tempfile's own error lists every folder it tried, the
    # home folder among them.
    def test_no_usable_temporary_folder(self):
        def unreachable(*args, **kwargs):
            raise AssertionError("nothing is built or run without a folder")
        tried = FileNotFoundError(errno.ENOENT, "No usable temporary directory found in "
                                                "['C:\\\\Users\\\\someone\\\\AppData\\\\Local\\\\Temp']")
        named = PermissionError(errno.EACCES, "Permission denied", str(Path("someone") / "lapisid-capture-x"))
        for error in (tried, named):
            with self.subTest(error=type(error).__name__), \
                    mock.patch.object(lab, "find_clang", return_value="clang-path"), \
                    mock.patch.object(lab.tempfile, "TemporaryDirectory", side_effect=error), \
                    mock.patch.object(lab, "build_collector", unreachable), \
                    mock.patch.object(lab, "run_collector_program", unreachable):
                with self.assertRaises(OSError if error is named else lab.LabReferenceError) as caught:
                    lab.build_and_run_collector(RUN, FAKE)
            if error is tried:
                self.assertEqual(str(caught.exception), "no usable temporary folder for the collector build")
                self.assertTrue(caught.exception.__suppress_context__)
            else:
                # One that names its file goes on, and describe names the
                # file's last part only.
                self.assertIs(caught.exception, named)
                self.assertEqual(files.describe(named), "[Errno 13] Permission denied: 'lapisid-capture-x'")

    def test_a_build_or_run_error_is_not_the_temporary_folder(self):
        # Final review FT-4: an OSError without a file name from the build
        # or the run (on Windows any failed process start, such as a program
        # that policy or an antivirus blocks) goes on as it is, not as the
        # temporary folder's message; MainTests checks main's [FAIL] line
        # (fix review FX-T-9). The temporary folder here is a real one,
        # removed afterwards.
        blocked = PermissionError(errno.EACCES, "This program is blocked by group policy (simulated)")
        missing = FileNotFoundError(errno.ENOENT, "The system cannot find the file specified (simulated)")

        def raising(error):
            def step(*args, **kwargs):
                raise error
            return step

        def unreachable(*args, **kwargs):
            raise AssertionError("nothing is run after a failed build")
        for build, run, error in ((raising(blocked), unreachable, blocked),
                                  (lambda *args, **kwargs: None, raising(missing), missing)):
            with self.subTest(error=type(error).__name__), \
                    mock.patch.object(lab, "find_clang", return_value="clang-path"), \
                    mock.patch.object(lab, "build_collector", build), \
                    mock.patch.object(lab, "run_collector_program", run):
                with self.assertRaises(OSError) as caught:
                    lab.build_and_run_collector(RUN, FAKE)
            self.assertIs(caught.exception, error)


@unittest.skipUnless(shutil.which("clang"), "clang is needed to build the collector")
class CollectorTests(unittest.TestCase):
    """The collector's fake build, run for real; the real build is never run."""

    @classmethod
    def setUpClass(cls):
        cls.clang = lab.find_clang()
        if cls.clang is None:
            raise AssertionError("find_clang does not find the clang that is on PATH")
        cls.work = tempfile.TemporaryDirectory()
        cls.program = Path(cls.work.name) / "capture-fake.exe"
        lab.build_collector(cls.clang, cls.program, FAKE)
        assert_fake_build(cls.program)

    @classmethod
    def tearDownClass(cls):
        cls.work.cleanup()

    def run_direct(self, env):
        assert_fake_build(self.program)
        return subprocess.run([str(self.program)], capture_output=True, text=True, env=env,
                              stdin=subprocess.DEVNULL, timeout=60, check=False)

    def run_program(self, run_token):
        assert_fake_build(self.program)
        return lab.run_collector_program(self.program, run_token)

    def assert_single_fail_line(self, stderr):
        lines = stderr.splitlines()
        self.assertEqual(len(lines), 1, stderr)
        self.assertTrue(lines[0].startswith("[FAIL] "))
        assert_no_values(self, stderr)

    def test_round_trip_through_build_and_run(self):
        real = lab.run_collector_program

        def checked(program, run_token):
            assert_fake_build(program)
            return real(program, run_token)
        with mock.patch.object(lab, "run_collector_program", checked):
            text = lab.build_and_run_collector(RUN, FAKE)
        processors = lab.parse_capture(text, RUN)
        # Compared without a diff, so that a real capture is never printed.
        self.assertTrue(processors == synthetic(4), "not the fake capture")
        payload = lab.build_lab_payload(processors, MICROCODE, expected_digest(*BIOS))
        self.assertEqual(payload["topology"], {"logical_processor_count": 4, "address_leaf_ecx": 0x2003})

    def test_output_is_bound_to_the_run_token(self):
        text = self.run_program(RUN)
        self.assertTrue(lab.parse_capture(text, RUN) == synthetic(4), "not the fake capture")
        with self.assertRaises(lab.LabReferenceError):
            lab.parse_capture(text, OTHER_RUN)

    def test_token_binds_but_does_not_authenticate(self):
        # The documented limit (docs/16 section 3): any well-formed token is
        # accepted and echoed, so a caller that sets the variable itself gets
        # the capture. Agents therefore never set it (CLAUDE.md).
        base = {key: value for key, value in os.environ.items() if key.upper() != lab.RUN_TOKEN_ENV}
        result = self.run_direct(dict(base, **{lab.RUN_TOKEN_ENV: OTHER_RUN}))
        self.assertEqual(result.returncode, 0)
        self.assertTrue(lab.parse_capture(result.stdout, OTHER_RUN) == synthetic(4), "not the fake capture")
        with self.assertRaises(lab.LabReferenceError):
            lab.parse_capture(result.stdout, RUN)

    def test_direct_runs_are_refused(self):
        base = {key: value for key, value in os.environ.items() if key.upper() != lab.RUN_TOKEN_ENV}
        for token in (None, "", "0" * 31, "0" * 33, "g" * 32, "A" * 32, RUN + "\n"):
            with self.subTest(token=token):
                env = dict(base) if token is None else dict(base, **{lab.RUN_TOKEN_ENV: token})
                result = self.run_direct(env)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, "")
                self.assert_single_fail_line(result.stderr)
                self.assertIn("run token", result.stderr)

    def test_failures_are_relayed(self):
        reasons = {"output": "standard output is not a pipe",
                   "numbers": "not every active logical processor can be reached",
                   "pin": "could not run on a logical processor",
                   "migrate": "the thread left its logical processor"}
        for step, reason in reasons.items():
            with self.subTest(step=step):
                with mock.patch.dict(os.environ, {"LAPISID_CAPTURE_FAKE_FAIL": step}):
                    with self.assertRaises(lab.LabReferenceError) as caught:
                        self.run_program(RUN)
                    direct = self.run_direct(dict(os.environ, **{lab.RUN_TOKEN_ENV: RUN}))
                self.assertIn(reason, str(caught.exception))
                assert_no_values(self, str(caught.exception))
                self.assertEqual(direct.returncode, 2)
                self.assert_single_fail_line(direct.stderr)

    @unittest.skipUnless(os.name == "nt", "a closed pipe ends a POSIX writer with SIGPIPE")
    def test_write_failure_is_reported(self):
        # The reader of stdout is gone before the run starts, and the run
        # has stdin from the null device and a time limit: a collector that
        # kept retrying its write fails the test instead of hanging the gate
        # (writer review WZ-T-2).
        assert_fake_build(self.program)
        env = dict(os.environ, **{lab.RUN_TOKEN_ENV: RUN})
        read_end, write_end = os.pipe()
        os.close(read_end)
        try:
            result = subprocess.run([str(self.program)], stdout=write_end, stderr=subprocess.PIPE,
                                    stdin=subprocess.DEVNULL, env=env, timeout=60, check=False)
        finally:
            os.close(write_end)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stderr.decode("ascii").strip(), "[FAIL] could not write the capture")

    def test_build_failure_is_reported(self):
        with tempfile.TemporaryDirectory() as work:
            with self.assertRaises(lab.LabReferenceError) as caught:
                lab.build_collector(self.clang, Path(work) / "broken.exe", FAKE + ("-std=not-a-standard",))
        self.assertIn("could not build the CPUID collector with clang: ", str(caught.exception))
        self.assertIn("error", str(caught.exception))

    @unittest.skipUnless(os.name == "nt", "the real collector is a Windows program")
    def test_real_collector_links_and_is_refused_to_run(self):
        # The owner's build step, with the owner's flags and folder. The
        # result is never run: it lacks the fake build's marker.
        with tempfile.TemporaryDirectory() as work:
            program = Path(work) / "capture-real.exe"
            lab.build_collector(self.clang, program)
            self.assertTrue(program.is_file())
            self.assertNotIn(FAKE_MARKER, program.read_bytes())
            with self.assertRaises(HostAccess):
                assert_fake_build(program)


class CollectorSourceTests(unittest.TestCase):
    """What the collector may call, without a compiler."""

    ALLOWED_CALLS = {
        # C library
        "printf", "fprintf", "fflush", "ferror", "getenv", "strcmp",
        # Win32: affinity, processor numbers and the standard output handle
        "GetActiveProcessorGroupCount", "GetProcessAffinityMask", "GetCurrentProcess",
        "GetActiveProcessorCount", "SetThreadAffinityMask", "GetCurrentThread",
        "GetCurrentProcessorNumberEx", "Sleep", "GetStdHandle", "GetFileType",
        # the CPUID statement and macros
        "__volatile__", "UINT32_C",
    }
    KEYWORDS = {"if", "for", "while", "return", "sizeof", "switch"}
    ALLOWED_HEADERS = {"stddef.h", "stdint.h", "stdio.h", "stdlib.h", "string.h", "windows.h"}

    def setUp(self):
        self.source = COLLECTOR_SOURCE.read_text(encoding="utf-8")

    def code(self):
        code = re.sub(r"/\*.*?\*/", " ", self.source, flags=re.S)
        code = re.sub(r"//[^\n]*", " ", code)
        code = re.sub(r'"(?:\\.|[^"\\])*"', '""', code)
        code = re.sub(r"'(?:\\.|[^'\\])*'", "''", code)
        return "\n".join(line for line in code.splitlines() if not line.lstrip().startswith("#"))

    def test_collector_calls_only_allowed_functions(self):
        code = self.code()
        defined = set(re.findall(r"^(?:static\s+)?(?:const\s+)?\w+\s+\**(\w+)\s*\(", code, re.M))
        called = set(re.findall(r"\b([A-Za-z_]\w*)\s*\(", code)) - self.KEYWORDS - defined
        self.assertEqual(called - self.ALLOWED_CALLS, set())
        self.assertIn("main", defined)

    def test_fake_marker_only_in_the_fake_build(self):
        code = re.sub(r"/\*.*?\*/", " ", self.source, flags=re.S)
        literal = '"' + FAKE_MARKER.decode() + '"'
        blocks = re.findall(r"^#if defined\(LAPISID_CAPTURE_FAKE\)\n(.*?)^#else\n", code, re.M | re.S)
        self.assertEqual(len(blocks), 2)
        self.assertEqual(code.count(FAKE_MARKER.decode()), 1)
        self.assertEqual(sum(block.count(literal) for block in blocks), 1)

    def test_collector_headers_and_cpuid_only(self):
        headers = set(re.findall(r"^#include <([^>]+)>", self.source, re.M))
        self.assertEqual(headers - self.ALLOWED_HEADERS, set())
        self.assertNotIn('#include "', self.source)
        self.assertEqual(re.findall(r'__asm__\s+__volatile__\s*\(\s*"([^"]*)"', self.source), ["cpuid"])
        self.assertEqual(self.source.count("__asm__"), 1)
        self.assertEqual(self.source.count("asm"), 1)


if __name__ == "__main__":
    unittest.main()
