import contextlib
import copy
import errno
import functools
import hashlib
import hmac
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
import warnings
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import lapisid_files as files
import lapisid_platform_records as records
from lapisid_platform_records import (
    ACPICA_SIGNATURES, ATTESTED_PARTS, AUTH_DOMAIN, CONFIG_DOMAIN, CONFIG_KEYS, FIXTURE_KEY_ID,
    GCD_TYPES, HEADERLESS_SIGNATURES, IOMMU_SIGNATURES, LP_MAX_COUNT, NON_RAM_TYPES, PUBLIC_TEST_KEY,
    XSDT_KNOWN_SIGNATURES, XSDT_MAX, PlatformRecordError, build_signed_record, canonical_payload,
    configuration_digest, load_platform_key, make_lab_payload, payload_mac, unknown_signatures,
    validate_platform_payload, verify_platform_bundle, verify_platform_file,
)
from lapisid_profiles import json_text
from lapisid_reference_profiles import AUTH_DOMAIN as CPU_AUTH_DOMAIN
from lapisid_reference_profiles import ReferenceProfileError, verify_reference_bundle

TEST_KEY = bytes(range(32))
TEST_KEY_ID = "lab-platform-signer-v1"
# A key and key id that are neither the public test key nor the fixture's,
# for host-private records. Synthetic: they sign nothing outside these tests.
OTHER_KEY = bytes(range(32, 64))
OTHER_KEY_ID = "lab-platform-test-v1"
BUNDLE_PATH = ROOT / "tests/fixtures/platform-record.lab.json"
KEY_PATH = ROOT / "tests/fixtures/cpu-reference-signing.lab.hex"
CPU_BUNDLE_PATH = ROOT / "tests/fixtures/cpu-reference.lab.json"
TOOL_PATH = ROOT / "tools/lapisid_platform_records.py"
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
SCHEMA_PATH = ROOT / "schemas/platform-record.schema.json"
IDENTIFIER_WORDS = ("serial", "uuid", "mac", "hostname", "dsn", "subsystem")
PASS_FIXTURE = ("6 XSDT Signatures, 4 PCI functions, x2APIC validation: 4 LPs")
# Every 4-character ACPI_SIG_* value of ACPICA a918446f (actbl.h, actbl1.h,
# actbl2.h and actbl3.h without ACPI_UNDEFINED_TABLES), written out here so
# that a changed name in the tool's list fails a test (review QT-6).
ACPICA_A918446F = frozenset('''
    AEST AGDI APIC APMT ASF! ASPT BDAT BERT BGRT BOOT CCEL CDAT CEDT CPEP CSRT
    DBG2 DBGP DMAR DRTM DSDT DTPR ECDT EINJ ERDT ERST FACP FACS FPDT GTDT HEST
    HMAT HPET IBFT IORT IOVT IVRS KEYP LPIT MATR MCFG MCHI MISC MPAM MPST MRRM
    MSCT MSDM NFIT NHLT OSDT PCCT PDTT PHAT PMTT PPTT PRMT PSDT RAS2 RASF RGRT
    RHCT RIMT RSDT S3PT SBST SDEI SDEV SLIC SLIT SPCR SPMI SRAT SSDT STAO SVKL
    SWFT TCPA TDEL TPM2 UBRT UEFI VIOT WAET WDAT WDDT WDRT WPBT WSMT XENV XSDT
    XXXX'''.split())


def run_tool(*arguments):
    """The CLI in isolated mode: no environment setting reaches the interpreter.
    stdin is the null device and a run has a time limit: a regression fails,
    it does not hang (writer review FY-T-6)."""
    return subprocess.run([sys.executable, "-I", str(TOOL_PATH), *arguments],
                          text=True, encoding="utf-8", capture_output=True, stdin=subprocess.DEVNULL,
                          timeout=120, check=False)


def run_probe(point, *arguments, merged=False, from_c=False, options=(), stdout=subprocess.PIPE):
    """The CLI in isolated mode as __main__ of tests/unit/interrupt_probe.py,
    with one simulated Ctrl+C at point (final review FC-1), after the
    probe's options (fix review FX-C-2, FX-C-3, FX-T-6); merged puts stderr
    on stdout's pipe, from_c starts the probe from python -c (PROBE_FROM_C),
    and stdout can be another file descriptor. A traceback names folders in
    the console's code page, hence backslashreplace, and NO_COLOR keeps it
    plain where FORCE_COLOR is set (FX-T-2). stdin is the null device and a
    run has a time limit: a regression fails, it does not hang (FX-T-7)."""
    start = [sys.executable, "-I", "-c", PROBE_FROM_C] if from_c else [sys.executable, "-I"]
    return subprocess.run([*start, str(PROBE_PATH), *options, point, str(TOOL_PATH), *arguments],
                          text=True, encoding="utf-8", errors="backslashreplace",
                          env=dict(os.environ, NO_COLOR="1"), stdin=subprocess.DEVNULL, stdout=stdout,
                          stderr=subprocess.STDOUT if merged else subprocess.PIPE, timeout=120, check=False)


def reseal(payload):
    """Point the attestation at the payload's configuration again after a change."""
    if isinstance(payload.get("x2apic_validation"), dict):
        payload["x2apic_validation"]["configuration_sha256"] = configuration_digest(payload)
    return payload


def host_private(payload=None):
    """The lab payload as a real record would be marked: host-private, a
    nonzero firmware digest, and no attestation (docs/18 section 24, Q18)."""
    payload = copy.deepcopy(payload or make_lab_payload())
    payload["sensitivity"] = "host-private"
    payload["firmware"]["firmware_sha256"] = "ab" * 32
    payload["x2apic_validation"] = None
    return payload


def mac_bundle(payload, key=TEST_KEY, key_id=TEST_KEY_ID):
    """A bundle whose MAC is correct but whose payload no signer checked."""
    return {"schema_version": 1, "payload": payload,
            "authentication": {"algorithm": "HMAC-SHA256", "key_id": key_id,
                               "mac": payload_mac(payload, key)}}


def property_names(schema):
    """Every property name an object schema below schema declares."""
    names = []
    if isinstance(schema, dict):
        for key, value in schema.items():
            if key == "properties" and isinstance(value, dict):
                names.extend(value)
            names.extend(property_names(value))
    elif isinstance(schema, list):
        for value in schema:
            names.extend(property_names(value))
    return names


def identifier_hits(names):
    return sorted(name for name in names if any(word in name.lower() for word in IDENTIFIER_WORDS))


def payload_strings(node):
    """Every object key and string value under node."""
    if isinstance(node, dict):
        return [text for key, value in node.items() for text in [key, *payload_strings(value)]]
    if isinstance(node, list):
        return [text for value in node for text in payload_strings(value)]
    return [node] if isinstance(node, str) else []


def c_signature_table(name):
    """The 4-byte Signatures of a static table in src/firmware/acpi/acpi_tables.c."""
    source = (ROOT / "src/firmware/acpi/acpi_tables.c").read_text(encoding="utf-8")
    body = re.search(rf"static const uint8_t {name}\[\d+\]\[4\] = \{{(.*?)\n\}};", source, re.S)
    rows = re.findall(r"\{(0x[0-9a-f]{2}), (0x[0-9a-f]{2}), (0x[0-9a-f]{2}), (0x[0-9a-f]{2})\}", body.group(1))
    return {bytes(int(byte, 16) for byte in row).decode("ascii") for row in rows}


def integer_fields(node, where=""):
    """{location: (minimum, maximum, multipleOf)} of every bounded integer
    property below a schema node: #name for a $defs entry, .name for a
    property, [] for an array's items."""
    found = {}
    if not isinstance(node, dict):
        return found
    if node.get("type") == "integer" and "minimum" in node:
        found[where] = (node["minimum"], node["maximum"], node.get("multipleOf", 1))
    for name, child in node.get("$defs", {}).items():
        found.update(integer_fields(child, f"#{name}"))
    for name, child in node.get("properties", {}).items():
        found.update(integer_fields(child, f"{where}.{name}"))
    if "items" in node:
        found.update(integer_fields(node["items"], f"{where}[]"))
    return found


def bdf_world(payload, segment=0, bus=0, device=0, function=0):
    """One root bridge of segment over buses 0..255 and one bridge function
    at the BDF, which is both the hot-plug port and the tunnel host."""
    payload["root_bridges"] = [{"segment": segment, "bus_start": 0, "bus_end": 255,
                                "memory_windows": [{"base": 0x80000000, "size": 0x1000}], "io_windows": []}]
    payload["pci_functions"] = [{"segment": segment, "bus": bus, "device": device, "function": function,
                                 "vendor_id": 0x1234, "device_id": 0, "class_code": 0x060400,
                                 "revision_id": 0, "header_type": 0x01}]
    reference = {"segment": segment, "bus": bus, "device": device, "function": function}
    payload["hotplug_ports"] = [dict(reference)]
    payload["tunnel_hosts"] = [dict(reference)]


def run_main(*arguments):
    """main() in this process, for cases that patch the module: (code, stdout, stderr).
    main turns Ctrl+C into a [FAIL] line (re-review RW-1); one that escapes
    fails the test here, instead of stopping the whole test run."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = records.main(list(arguments))
        except KeyboardInterrupt:
            raise AssertionError("KeyboardInterrupt escaped main()") from None
    return code, out.getvalue(), err.getvalue()


class PosixOs:
    """The os module as the tool sees it on a POSIX host: os.name is "posix",
    everything else is the real module. Runs the hard-link branch on
    Windows too (NTFS has hard links); calls lists every call to an
    overridden name, with its positional and keyword arguments."""

    name = "posix"

    def __init__(self, **overrides):
        self.overrides = overrides
        self.calls = []

    def __getattr__(self, attribute):
        if attribute in self.overrides:
            override = self.overrides[attribute]

            def spy(*arguments, **keywords):
                self.calls.append((attribute, arguments, keywords))
                return override(*arguments, **keywords)
            return spy
        return getattr(os, attribute)


def c_define(path, name):
    match = re.search(rf"#define {name} (\d+)u\b", (ROOT / path).read_text(encoding="utf-8"))
    return int(match.group(1))


class PlatformRecordTests(unittest.TestCase):
    def assert_refused(self, change, reason, payload=None, check_attestation=True, seal=True):
        payload = copy.deepcopy(payload or make_lab_payload())
        change(payload)
        if seal:
            reseal(payload)
        with self.assertRaises(PlatformRecordError) as caught:
            validate_platform_payload(payload, check_attestation)
        self.assertIn(reason, str(caught.exception))

    def assert_accepted(self, change, payload=None, key=TEST_KEY, key_id=TEST_KEY_ID):
        payload = copy.deepcopy(payload or make_lab_payload())
        change(payload)
        reseal(payload)
        validate_platform_payload(payload)
        bundle = build_signed_record(payload, key, key_id)
        self.assertEqual(verify_platform_bundle(bundle, key, key_id), payload)
        return payload

    def assert_cli_refused(self, result, reason):
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertTrue(result.stderr.startswith("[FAIL] "), result.stderr)
        self.assertIn(reason, result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertNotIn("[PASS]", result.stdout)

    # P1
    def test_fixture_verifies(self):
        key = load_platform_key(KEY_PATH)
        self.assertEqual(key, TEST_KEY)
        payload = verify_platform_file(BUNDLE_PATH, key, TEST_KEY_ID)
        self.assertEqual(payload, make_lab_payload())
        result = run_tool("verify", str(BUNDLE_PATH), "--key-file", str(KEY_PATH), "--key-id", TEST_KEY_ID)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, f"[PASS] authenticated platform record v1: {PASS_FIXTURE}\n")
        self.assertEqual(result.stderr, "")

    # P2
    def test_committed_fixture_matches_generator(self):
        bundle = build_signed_record(make_lab_payload(), TEST_KEY, TEST_KEY_ID)
        # Git stores LF; a Windows checkout under core.autocrlf may hold CRLF.
        text = BUNDLE_PATH.read_bytes().decode("utf-8").replace("\r\n", "\n")
        self.assertEqual(text, json_text(bundle))
        self.assertTrue(text.endswith("}\n"))
        self.assertNotIn("\r", text)

    # P3
    def test_mac_domain_separation(self):
        payload = make_lab_payload()
        bundle = build_signed_record(payload, TEST_KEY, TEST_KEY_ID)
        expected = hmac.new(TEST_KEY, b"LAPISID-PLATFORM-RECORD-V1\x00" + canonical_payload(payload),
                            hashlib.sha256).hexdigest()
        self.assertEqual(bundle["authentication"]["mac"], expected)
        self.assertEqual(AUTH_DOMAIN, b"LAPISID-PLATFORM-RECORD-V1\x00")
        # MAC domain separation: the same payload under the CPU reference's domain fails.
        forged = copy.deepcopy(bundle)
        forged["authentication"]["mac"] = hmac.new(
            TEST_KEY, CPU_AUTH_DOMAIN + canonical_payload(payload), hashlib.sha256).hexdigest()
        with self.assertRaisesRegex(PlatformRecordError, "authentication failed"):
            verify_platform_bundle(forged, TEST_KEY, TEST_KEY_ID)
        self.assertEqual(AUTH_DOMAIN[:8], CPU_AUTH_DOMAIN[:8])
        self.assertNotEqual(AUTH_DOMAIN[8:9], CPU_AUTH_DOMAIN[8:9])
        # Schema and version separation, not MAC domains: each verifier refuses
        # the other kind's envelope before it computes a MAC.
        with self.assertRaises(ReferenceProfileError) as caught:
            verify_reference_bundle(bundle, TEST_KEY)
        self.assertIn("schema_version 1 bundle refused", str(caught.exception))
        cpu_bundle = json.loads(CPU_BUNDLE_PATH.read_text(encoding="utf-8"))
        with self.assertRaises(PlatformRecordError) as caught:
            verify_platform_bundle(cpu_bundle, TEST_KEY)
        self.assertIn("$.schema_version: expected constant 1", str(caught.exception))

    # P4
    def test_tamper(self):
        bundle = build_signed_record(make_lab_payload(), TEST_KEY, TEST_KEY_ID)
        tampers = {
            "xsdt_signatures[0]": lambda p: p["acpi"]["xsdt_signatures"].__setitem__(0, "SSDT"),
            "pci vendor_id": lambda p: p["pci_functions"][0].__setitem__("vendor_id", 0x1235),
            "memory window size": lambda p: p["root_bridges"][0]["memory_windows"][0].__setitem__(
                "size", 0x00021000),
            "gcd_type": lambda p: p["non_ram"]["gcd"][0].__setitem__("gcd_type", 3),
            "attested LP count": lambda p: p["x2apic_validation"].__setitem__("logical_processor_count", 8),
        }
        for name, tamper in tampers.items():
            with self.subTest(name=name):
                forged = copy.deepcopy(bundle)
                tamper(forged["payload"])
                with self.assertRaisesRegex(PlatformRecordError, "authentication failed"):
                    verify_platform_bundle(forged, TEST_KEY, TEST_KEY_ID)

    # P5
    def test_keys(self):
        bundle = build_signed_record(make_lab_payload(), TEST_KEY, TEST_KEY_ID)
        with self.assertRaisesRegex(PlatformRecordError, "authentication failed"):
            verify_platform_bundle(bundle, OTHER_KEY, TEST_KEY_ID)
        with self.assertRaisesRegex(PlatformRecordError, "does not match the provisioned signer"):
            verify_platform_bundle(bundle, TEST_KEY, "lab-other-signer-v1")
        # The CLI passes --key-id through (review QT-2).
        self.assert_cli_refused(run_tool("verify", str(BUNDLE_PATH), "--key-file", str(KEY_PATH),
                                         "--key-id", "lab-other-signer-v1"), "does not match the provisioned signer")
        secret = "5c" * 31 + "5d"
        with tempfile.TemporaryDirectory() as folder:
            key_path = Path(folder) / "key.hex"
            # bytes.fromhex skips whitespace between bytes: 32 bytes with a
            # space inside are still not "exactly 64 hex characters".
            for text in (secret[:63], secret + "5", secret[:62] + "g5", secret[:32] + " " + secret[32:62],
                         secret[:32] + " " + secret[32:],
                         secret[:20] + " " + secret[20:40] + " " + secret[40:62]):
                with self.subTest(length=len(text)):
                    key_path.write_text(text, encoding="ascii")
                    with self.assertRaisesRegex(PlatformRecordError, "32 bytes") as caught:
                        load_platform_key(key_path)
                    self.assertNotIn(text[:16], str(caught.exception))
                    result = run_tool("verify", str(BUNDLE_PATH), "--key-file", str(key_path))
                    self.assert_cli_refused(result, "32 bytes")
                    self.assertNotIn(text[:16], result.stdout + result.stderr)
            key_path.write_text(secret + "\n", encoding="ascii")
            self.assertEqual(load_platform_key(key_path), bytes.fromhex(secret))
            # Windows PowerShell 5.1 writes a BOM with -Encoding utf8 (review QT-8).
            for data in (b"\xef\xbb\xbf" + secret.encode("ascii"), b"\xef\xbb\xbf" + secret.upper().encode("ascii")
                         + b"\r\n", b" \t" + secret.encode("ascii") + b"\r\n\r\n",
                         b"\xef\xbb\xbf\r\n" + secret.encode("ascii"), b"\xef\xbb\xbf " + secret.encode("ascii")):
                with self.subTest(data=data[:4]):
                    key_path.write_bytes(data)
                    self.assertEqual(load_platform_key(key_path), bytes.fromhex(secret))
            for data in (b"\xef\xbb\xbf\xef\xbb\xbf" + secret.encode("ascii"), secret[:32].encode("ascii")
                         + b"\xef\xbb\xbf" + secret[32:].encode("ascii"), secret.encode("utf-16"),
                         secret[:63].encode("ascii") + "\u0665".encode("utf-8"), b"",
                         b" \xef\xbb\xbf" + secret.encode("ascii")):
                with self.subTest(refused=data[:4]):
                    key_path.write_bytes(data)
                    with self.assertRaisesRegex(PlatformRecordError, "exactly 32 bytes as hex"):
                        load_platform_key(key_path)
            # A path that cannot be read says so by the reason alone: no
            # content, and no path, which can carry the account name.
            for unreadable in (Path(folder) / "missing.hex", Path(folder)):
                with self.subTest(unreadable=unreadable.name):
                    with self.assertRaises(PlatformRecordError) as caught:
                        load_platform_key(unreadable)
                    self.assertRegex(str(caught.exception),
                                     r"\Acannot read the platform key file \([A-Za-z ]+\)\Z")
                    result = run_tool("verify", str(BUNDLE_PATH), "--key-file", str(unreadable))
                    self.assert_cli_refused(result, "cannot read the platform key file")
                    # The folder's own name finds a path in any form, an
                    # OSError's escaped repr included (review T6).
                    self.assertNotIn(Path(folder).name, result.stdout + result.stderr)

    # P6
    def test_schema_strict(self):
        bundle = build_signed_record(make_lab_payload(), TEST_KEY, TEST_KEY_ID)
        for where in ("envelope", "authentication"):
            with self.subTest(where=where):
                forged = copy.deepcopy(bundle)
                (forged if where == "envelope" else forged["authentication"])["extra"] = 1
                with self.assertRaisesRegex(PlatformRecordError, "unknown property 'extra'"):
                    verify_platform_bundle(forged, TEST_KEY, TEST_KEY_ID)
        nested = {
            "payload": lambda p: p,
            "firmware": lambda p: p["firmware"],
            "acpi": lambda p: p["acpi"],
            "root bridge": lambda p: p["root_bridges"][0],
            "memory window": lambda p: p["root_bridges"][0]["memory_windows"][0],
            "io window": lambda p: p["root_bridges"][0]["io_windows"][0],
            "pnp0c02": lambda p: p["pnp0c02"],
            "pnp0c02 memory": lambda p: p["pnp0c02"]["memory"][0],
            "pnp0c02 io": lambda p: p["pnp0c02"]["io"][0],
            "non_ram": lambda p: p["non_ram"],
            "memory_map entry": lambda p: p["non_ram"]["memory_map"][0],
            "gcd entry": lambda p: p["non_ram"]["gcd"][0],
            "pci function": lambda p: p["pci_functions"][0],
            "hot-plug port": lambda p: p["hotplug_ports"][0],
            "x2apic_validation": lambda p: p["x2apic_validation"],
        }
        for name, target in nested.items():
            with self.subTest(unknown=name):
                self.assert_refused(lambda p, target=target: target(p).__setitem__("extra", 1),
                                    "unknown property 'extra'")
        tunnel = make_lab_payload()
        tunnel["tunnel_hosts"] = [{"segment": 0, "bus": 1, "device": 0, "function": 0, "extra": 1}]
        self.assert_refused(lambda p: None, "unknown property 'extra'", payload=tunnel)
        for name, target in nested.items():
            for key in list(target(make_lab_payload())):
                with self.subTest(missing=f"{name}.{key}"):
                    self.assert_refused(lambda p, target=target, key=key: target(p).pop(key),
                                        f"required property {key!r} missing", seal=False)
        for value in (2, "1", True, 1.0):
            with self.subTest(schema_version=value):
                forged = copy.deepcopy(bundle)
                forged["schema_version"] = value
                with self.assertRaisesRegex(PlatformRecordError, "expected constant 1"):
                    verify_platform_bundle(forged, TEST_KEY, TEST_KEY_ID)
        forged = copy.deepcopy(bundle)
        forged["authentication"]["algorithm"] = "none"
        with self.assertRaisesRegex(PlatformRecordError, "expected constant 'HMAC-SHA256'"):
            verify_platform_bundle(forged, TEST_KEY, TEST_KEY_ID)
        for key_id in ("Lab-signer", "la", "lab_signer", "x" * 65):
            with self.subTest(key_id=key_id):
                with self.assertRaisesRegex(PlatformRecordError, "authentication.key_id"):
                    build_signed_record(make_lab_payload(), TEST_KEY, key_id)

    # P7
    def test_xsdt_signatures(self):
        def set_list(signatures):
            return lambda p: p["acpi"].__setitem__("xsdt_signatures", signatures)
        self.assert_refused(set_list([]), "invalid array size")
        self.assert_refused(set_list(["FACP", "APIC"] + ["SSDT"] * 255), "invalid array size")
        accepted = self.assert_accepted(set_list(["FACP", "APIC"] + ["SSDT"] * 254))
        self.assertEqual(len(accepted["acpi"]["xsdt_signatures"]), XSDT_MAX)
        for position in range(4):
            for byte in ("a", " ", "-", "É") + (("!",) if position < 3 else ()):
                name = "HPET"[:position] + byte + "HPET"[position + 1:]
                with self.subTest(name=name):
                    self.assert_refused(set_list(["FACP", "APIC", name]), "invalid string format")
        for name in ("HPE", "HPETS", ""):
            with self.subTest(name=name):
                self.assert_refused(set_list(["FACP", "APIC", name]), "invalid string format")
        self.assert_accepted(set_list(["FACP", "APIC", "ASF!", "RAS2", "DBG2"]))
        # The name rule is ACPICA's AcpiUtValidNameChar; whether ACPICA defines
        # the name is the signer's question (test_unknown_signatures).
        odd = reseal(make_lab_payload())
        odd["acpi"]["xsdt_signatures"] += ["_SDT", "SSD1"]
        validate_platform_payload(reseal(odd))
        self.assertEqual(unknown_signatures(odd), ["SSD1", "_SDT"])
        for name in sorted(HEADERLESS_SIGNATURES):
            with self.subTest(name=name):
                self.assert_refused(set_list(["FACP", "APIC", name]), "names no FACS or S3PT")
        self.assert_refused(set_list(["FACP", "SSDT"]), "exactly one APIC")
        self.assert_refused(set_list(["FACP", "APIC", "SSDT", "APIC"]), "exactly one APIC")

    # P8
    def test_integer_strictness(self):
        targets = {
            "base": lambda p: p["root_bridges"][0]["memory_windows"][0],
            "size": lambda p: p["root_bridges"][0]["memory_windows"][0],
            "bus": lambda p: p["pci_functions"][3],
            "vendor_id": lambda p: p["pci_functions"][0],
            "logical_processor_count": lambda p: p["x2apic_validation"],
        }
        for field, target in targets.items():
            for value, reason in ((True, "wrong JSON type"), (False, "wrong JSON type"),
                                  (1.0, "wrong JSON type"), ("1", "wrong JSON type"),
                                  (-1, "expected an integer")):
                with self.subTest(field=field, value=value):
                    self.assert_refused(
                        lambda p, t=target, f=field, v=value: t(p).__setitem__(f, v), reason)

        def last_window(base, size):
            return lambda p: p["root_bridges"][0]["memory_windows"].append({"base": base, "size": size})
        limit = 1 << 52
        self.assert_accepted(last_window(limit - 0x1000, 0x1000))
        self.assert_refused(last_window(limit - 0x1000, 0x1001), "base + size exceeds")
        self.assert_refused(last_window(limit, 1), "expected an integer")
        self.assert_refused(last_window(0xF0000000, limit + 1), "expected an integer")
        self.assert_refused(last_window(0xF0000000, 0), "expected an integer")

    # P9
    def test_io_ranges(self):
        def io_window(size):
            return lambda p: p["root_bridges"][0]["io_windows"][1].__setitem__("size", size)
        self.assert_accepted(io_window(0xF300))
        self.assert_refused(io_window(0xF301), "base + size exceeds 0x10000")

        def pnp_io(base, size):
            return lambda p: p["pnp0c02"]["io"].append({"base": base, "size": size})
        self.assert_accepted(pnp_io(0xFFFF, 1))
        self.assert_refused(pnp_io(0xFFFF, 2), "base + size exceeds 0x10000")
        self.assert_refused(pnp_io(0x10000, 1), "expected an integer 0..65535")

    # P10
    def test_canonical_lists(self):
        lists = {
            "memory_windows": (lambda p: p["root_bridges"][0], "memory_windows", None, 0x1000),
            "io_windows": (lambda p: p["root_bridges"][0], "io_windows", None, 0x10),
            "pnp0c02.memory": (lambda p: p["pnp0c02"], "memory", None, 0x1000),
            "pnp0c02.io": (lambda p: p["pnp0c02"], "io", None, 0x10),
            "memory_map": (lambda p: p["non_ram"], "memory_map", ("type", 0, 11), 0x1000),
            "gcd": (lambda p: p["non_ram"], "gcd", ("gcd_type", 1, 3), 0x1000),
        }
        for name, (owner, key, kind, unit) in lists.items():
            def entries(*spans, kinds=None, kind=kind):
                result = [{"base": base * unit, "size": size * unit} for base, size in spans]
                if kind is not None:
                    for entry, value in zip(result, kinds or [kind[1]] * len(result)):
                        entry[kind[0]] = value
                return result
            cases = {
                "unsorted": (entries((0x200, 1), (0x100, 1)), "ascending and disjoint"),
                "overlapping": (entries((0x100, 2), (0x101, 1)), "ascending and disjoint"),
                "repeated": (entries((0x100, 1), (0x100, 1)), "ascending and disjoint"),
                "adjacent": (entries((0x100, 1), (0x101, 1)), "adjacent entries of one kind"),
            }
            for case, (value, reason) in cases.items():
                with self.subTest(list=name, case=case):
                    self.assert_refused(lambda p, o=owner, k=key, v=value: o(p).__setitem__(k, v), reason)
            with self.subTest(list=name, case="gap"):
                self.assert_accepted(
                    lambda p, o=owner, k=key, v=entries((0x100, 1), (0x102, 1)): o(p).__setitem__(k, v))
            if kind is not None:
                with self.subTest(list=name, case="adjacent, types differ"):
                    value = entries((0x100, 1), (0x101, 1), kinds=[kind[1], kind[2]])
                    self.assert_accepted(lambda p, o=owner, k=key, v=value: o(p).__setitem__(k, v))
        # Nothing is normalized: validation and signing leave the input as it was.
        payload = make_lab_payload()
        before = copy.deepcopy(payload)
        validate_platform_payload(payload)
        bundle = build_signed_record(payload, TEST_KEY, TEST_KEY_ID)
        self.assertEqual(payload, before)
        self.assertEqual(bundle["payload"], before)

    # P10 at byte granularity: one byte of overlap, touching, one byte of gap.
    def test_canonical_boundaries(self):
        def check(first, second, kind=None, kinds=frozenset()):
            records._canonical_ranges([first, second], 1 << 52, "x", kind=kind, kinds=kinds)
        with self.assertRaisesRegex(PlatformRecordError, "ascending and disjoint"):
            check({"base": 0x1000, "size": 0x1001}, {"base": 0x2000, "size": 0x10})
        with self.assertRaisesRegex(PlatformRecordError, "adjacent entries of one kind"):
            check({"base": 0x1000, "size": 0x1000}, {"base": 0x2000, "size": 0x10})
        check({"base": 0x1000, "size": 0x0FFF}, {"base": 0x2000, "size": 0x10})
        with self.assertRaisesRegex(PlatformRecordError, "ascending and disjoint"):
            check({"base": 0x1000, "size": 0x1001, "gcd_type": 1}, {"base": 0x2000, "size": 0x10, "gcd_type": 3},
                  "gcd_type", GCD_TYPES)
        check({"base": 0x1000, "size": 0x1000, "gcd_type": 1}, {"base": 0x2000, "size": 0x10, "gcd_type": 3},
              "gcd_type", GCD_TYPES)

    # The schema's list bounds, each at its maximum and one above.
    def test_list_bounds(self):
        def windows(count, step, size):
            return [{"base": index * step, "size": size} for index in range(count)]
        bounded = {
            "memory_windows": (16, lambda p, v: p["root_bridges"][0].__setitem__(
                "memory_windows", [{"base": 0x100000000 + w["base"], "size": w["size"]} for w in v]),
                lambda n: windows(n, 0x2000, 0x1000)),
            "io_windows": (16, lambda p, v: p["root_bridges"][0].__setitem__("io_windows", v),
                           lambda n: windows(n, 0x100, 1)),
            "pnp0c02.memory": (256, lambda p, v: p["pnp0c02"].__setitem__("memory", v),
                               lambda n: windows(n, 0x2000, 0x1000)),
            "pnp0c02.io": (256, lambda p, v: p["pnp0c02"].__setitem__("io", v),
                           lambda n: windows(n, 0xFF, 1)),
            "memory_map": (1024, lambda p, v: p["non_ram"].__setitem__("memory_map", v),
                           lambda n: [dict(w, type=0) for w in windows(n, 0x2000, 0x1000)]),
            "gcd": (1024, lambda p, v: p["non_ram"].__setitem__("gcd", v),
                    lambda n: [dict(w, gcd_type=1) for w in windows(n, 0x2000, 0x1000)]),
        }
        for name, (maximum, place, make) in bounded.items():
            with self.subTest(list=name):
                self.assert_accepted(lambda p, place=place, v=make(maximum): place(p, v))
                self.assert_refused(lambda p, place=place, v=make(maximum + 1): place(p, v), "invalid array size")

        def inventory(count):
            functions = [{"segment": 0, "bus": index // 32, "device": index % 32, "function": 0,
                          "vendor_id": 0x1234, "device_id": 0, "class_code": 0x060400, "revision_id": 0,
                          "header_type": 0x01} for index in range(count)]
            references = [{key: f[key] for key in ("segment", "bus", "device", "function")} for f in functions]
            return functions, references
        functions, references = inventory(1024)
        self.assert_accepted(lambda p: p.update(pci_functions=functions, hotplug_ports=references,
                                                tunnel_hosts=references))
        more_functions, more_references = inventory(1025)
        for name, change in (("pci_functions", lambda p: p.update(pci_functions=more_functions, hotplug_ports=[])),
                             ("hotplug_ports", lambda p: p.update(pci_functions=functions,
                                                                  hotplug_ports=more_references)),
                             ("tunnel_hosts", lambda p: p.update(pci_functions=functions,
                                                                 tunnel_hosts=more_references))):
            with self.subTest(list=name):
                self.assert_refused(change, f"$.{name}: invalid array size")

    # P10, the kind check itself; the schema's enum refuses the same values first.
    def test_kind_check_without_the_schema(self):
        entry = {"base": 0x1000, "size": 0x1000, "type": 0}
        records._canonical_ranges([entry], 1 << 52, "x", kind="type", kinds=NON_RAM_TYPES)
        for value in (False, True, 1, 9, 16, "0"):
            with self.subTest(value=value):
                with self.assertRaisesRegex(PlatformRecordError, "not a permitted type"):
                    records._canonical_ranges([dict(entry, type=value)], 1 << 52, "x",
                                              kind="type", kinds=NON_RAM_TYPES)

    # P11
    def test_memory_map_types(self):
        def set_type(value):
            return lambda p: p["non_ram"]["memory_map"][0].__setitem__("type", value)
        for value in (0, 8, 10, 11, 12, 13, 14, 15):
            with self.subTest(accepted=value):
                self.assert_accepted(set_type(value))
        for value in (1, 2, 3, 4, 5, 6, 7, 9, 16, 0x70000000, True, False):
            with self.subTest(refused=value):
                self.assert_refused(set_type(value), "non_ram.memory_map[0].type")
        for field, value in (("base", 0x0009F800), ("size", 0x00061800), ("size", 0x800)):
            with self.subTest(field=field, value=value):
                self.assert_refused(
                    lambda p, f=field, v=value: p["non_ram"]["memory_map"][0].__setitem__(f, v),
                    "multiples of 4096")

    # P12
    def test_gcd_types(self):
        def set_type(value):
            return lambda p: p["non_ram"]["gcd"][0].__setitem__("gcd_type", value)
        for value in (1, 3, 4, 6):
            with self.subTest(accepted=value):
                self.assert_accepted(set_type(value))
        for value in (0, 2, 5, 7, True, False):
            with self.subTest(refused=value):
                self.assert_refused(set_type(value), "non_ram.gcd[0].gcd_type")
        # The GCD half has no page rule.
        self.assert_accepted(lambda p: p["non_ram"]["gcd"].append({"base": 0xFEF00800, "size": 0x10,
                                                                   "gcd_type": 3}))

    # P13
    def test_root_bridges(self):
        def bridge(segment, start, end, windows=(), io=()):
            return {"segment": segment, "bus_start": start, "bus_end": end,
                    "memory_windows": [{"base": b, "size": s} for b, s in windows],
                    "io_windows": [{"base": b, "size": s} for b, s in io]}

        def no_windows(p):
            p["root_bridges"][0]["memory_windows"] = []
        self.assert_refused(no_windows, "no memory window in any root bridge")
        self.assert_accepted(lambda p: p["root_bridges"][0].__setitem__("io_windows", []))
        self.assert_refused(lambda p: p["root_bridges"][0].update(bus_start=5, bus_end=4),
                            "expected an integer 5..255")
        first = lambda p: p["root_bridges"][0].update(bus_end=127)
        self.assert_refused(
            lambda p: (first(p), p["root_bridges"].append(bridge(0, 100, 255, [(0x100000000, 0x1000)]))),
            "bus ranges of one segment must be disjoint")
        self.assert_refused(
            lambda p: (first(p), p["root_bridges"].append(bridge(0, 127, 255, [(0x100000000, 0x1000)]))),
            "bus ranges of one segment must be disjoint")
        self.assert_accepted(
            lambda p: (first(p), p["root_bridges"].append(bridge(0, 128, 255, [(0x100000000, 0x1000)]))))
        self.assert_accepted(lambda p: p["root_bridges"].append(bridge(1, 0, 255, [(0x100000000, 0x1000)])))
        self.assert_refused(
            lambda p: p["root_bridges"].insert(0, bridge(1, 0, 255, [(0x100000000, 0x1000)])),
            "ascending by segment, then bus_start")
        self.assert_refused(
            lambda p: (first(p), p["root_bridges"].append(bridge(0, 200, 255, [(0x000A0000, 0x20000)]))),
            "windows of different root bridges overlap")
        self.assert_refused(
            lambda p: (first(p), p["root_bridges"].append(bridge(0, 200, 255, [(0x100000000, 1)],
                                                                 [(0x0CF8, 0x0010)]))),
            "windows of different root bridges overlap")
        self.assert_refused(
            lambda p: (first(p), p["root_bridges"].append(bridge(0, 200, 255, [(0x000BF000, 0x2000)]))),
            "windows of different root bridges overlap")
        self.assert_refused(
            lambda p: (first(p), p["root_bridges"].append(bridge(0, 200, 255, [(0x000BFFFF, 0x1000)]))),
            "windows of different root bridges overlap")
        self.assert_accepted(
            lambda p: (first(p), p["root_bridges"].append(bridge(0, 200, 255, [(0x000C0000, 0x1000)]))))
        many = [bridge(0, bus, bus, [(0x100000000 + bus * 0x1000, 0x1000)]) for bus in range(33)]
        self.assert_refused(lambda p: p.__setitem__("root_bridges", many), "invalid array size")
        self.assert_accepted(lambda p: (p.__setitem__("root_bridges", many[:32]),
                                        p.__setitem__("pci_functions", p["pci_functions"][:3])))

    # P14
    def test_pci_inventory(self):
        functions = lambda p: p["pci_functions"]
        self.assert_refused(lambda p: functions(p).reverse(), "strictly ascending")
        self.assert_refused(lambda p: functions(p).insert(1, copy.deepcopy(functions(p)[0])),
                            "strictly ascending")
        self.assert_refused(lambda p: functions(p)[3].__setitem__("device", 32), "expected an integer 0..31")
        self.assert_refused(lambda p: functions(p)[3].__setitem__("function", 8), "expected an integer 0..7")
        for vendor in (0x0000, 0xFFFF):
            with self.subTest(vendor=vendor):
                self.assert_refused(lambda p, v=vendor: functions(p)[0].__setitem__("vendor_id", v),
                                    "expected an integer 1..65534")
        self.assert_accepted(lambda p: functions(p)[0].__setitem__("vendor_id", 0xFFFE))
        for header in (0x03, 0x7F, 0x83):
            with self.subTest(header=header):
                self.assert_refused(lambda p, h=header: functions(p)[3].__setitem__("header_type", h),
                                    "layout must be 0, 1 or 2")
        for header in (0x02, 0x80, 0x81, 0x82):
            with self.subTest(header=header):
                self.assert_accepted(lambda p, h=header: functions(p)[3].__setitem__("header_type", h))
        self.assert_refused(lambda p: p["root_bridges"][0].__setitem__("bus_end", 1),
                            "pci_functions[3]: bus lies outside every root bridge of its segment")
        self.assert_refused(lambda p: functions(p)[3].__setitem__("segment", 1),
                            "pci_functions[3]: bus lies outside every root bridge of its segment")
        for field, high in (("device_id", 0xFFFF), ("class_code", 0xFFFFFF), ("revision_id", 0xFF)):
            with self.subTest(field=field):
                self.assert_accepted(lambda p, f=field, h=high: functions(p)[3].__setitem__(f, h))
                self.assert_refused(lambda p, f=field, h=high: functions(p)[3].__setitem__(f, h + 1),
                                    f"expected an integer 0..{high}")

        def many(p):
            p["pci_functions"] = [
                {"segment": 0, "bus": index // 32 % 256, "device": index % 32, "function": 0,
                 "vendor_id": 0x1234, "device_id": 0, "class_code": 0, "revision_id": 0, "header_type": 0}
                for index in range(1025)]
            p["hotplug_ports"] = []
        self.assert_refused(many, "invalid array size")

    # P15
    def test_references(self):
        def bdf(segment, bus, device, function):
            return {"segment": segment, "bus": bus, "device": device, "function": function}
        self.assert_refused(lambda p: p.__setitem__("hotplug_ports", [bdf(0, 0, 2, 0)]),
                            "hotplug_ports[0]: names no pci_functions entry")
        self.assert_refused(lambda p: p.__setitem__("hotplug_ports", [bdf(0, 1, 0, 0)]),
                            "hot-plug port must be a function with header layout 1")
        self.assert_accepted(lambda p: p["pci_functions"][1].__setitem__("header_type", 0x81))
        self.assert_refused(lambda p: p["pci_functions"][1].__setitem__("header_type", 0x02),
                            "hot-plug port must be a function with header layout 1")
        self.assert_refused(lambda p: p.__setitem__("tunnel_hosts", [bdf(0, 3, 0, 0)]),
                            "tunnel_hosts[0]: names no pci_functions entry")
        self.assert_accepted(lambda p: p.__setitem__("tunnel_hosts", [bdf(0, 1, 0, 0), bdf(0, 2, 0, 0)]))
        self.assert_refused(lambda p: p.__setitem__("tunnel_hosts", [bdf(0, 2, 0, 0), bdf(0, 1, 0, 0)]),
                            "ascending and unique")
        self.assert_refused(lambda p: p.__setitem__("tunnel_hosts", [bdf(0, 1, 0, 0), bdf(0, 1, 0, 0)]),
                            "ascending and unique")
        self.assert_refused(lambda p: p.__setitem__("hotplug_ports", [bdf(0, 0, 1, 0), bdf(0, 0, 1, 0)]),
                            "ascending and unique")
        self.assert_refused(lambda p: p.__setitem__("hotplug_ports", [bdf(0, 0, 1, 8)]),
                            "expected an integer 0..7")

    # P16
    def test_x2apic_validation(self):
        self.assert_accepted(lambda p: p.__setitem__("x2apic_validation", None))
        payload = make_lab_payload()
        payload["x2apic_validation"]["configuration_sha256"] = "00" * 32
        with self.assertRaisesRegex(PlatformRecordError, "does not match this payload's configuration digest"):
            build_signed_record(payload, TEST_KEY, TEST_KEY_ID)
        with self.assertRaisesRegex(PlatformRecordError, "does not match this payload's configuration digest"):
            verify_platform_bundle(mac_bundle(payload), TEST_KEY, TEST_KEY_ID)
        stale = make_lab_payload()
        stale["pci_functions"][3]["revision_id"] = 3
        with self.assertRaisesRegex(PlatformRecordError, "does not match this payload's configuration digest"):
            build_signed_record(stale, TEST_KEY, TEST_KEY_ID)
        for count in (0, 4097):
            with self.subTest(count=count):
                self.assert_refused(
                    lambda p, c=count: p["x2apic_validation"].__setitem__("logical_processor_count", c),
                    "expected an integer 1..4096")
        self.assert_accepted(lambda p: p["x2apic_validation"].__setitem__("logical_processor_count", 4096))
        for validation_id in ("x2apic-1", "lab-X", "lab-a", "lab-" + "a" * 57, "lab-pc name", "lab-\u00e91",
                              "lab_ab", "Lab-ab"):
            with self.subTest(validation_id=validation_id):
                self.assert_refused(
                    lambda p, v=validation_id: p["x2apic_validation"].__setitem__("validation_id", v),
                    "x2apic_validation.validation_id: invalid string format")
        for validation_id in ("lab-ab", "lab-" + "a" * 56, "lab-0-9"):
            with self.subTest(accepted=validation_id):
                self.assert_accepted(
                    lambda p, v=validation_id: p["x2apic_validation"].__setitem__("validation_id", v))
        for signature in sorted(IOMMU_SIGNATURES):
            with self.subTest(signature=signature):
                self.assert_refused(lambda p, s=signature: p["acpi"]["xsdt_signatures"].append(s),
                                    f"the XSDT names {signature}")
                self.assert_accepted(lambda p, s=signature: (p["acpi"]["xsdt_signatures"].append(s),
                                                             p.__setitem__("x2apic_validation", None)))
        # The attestation cross-checks are off for config-digest only; the
        # range of the attested LP count is not.
        payload = make_lab_payload()
        payload["acpi"]["xsdt_signatures"].append("IVRS")
        validate_platform_payload(payload, check_attestation=False)
        payload["x2apic_validation"]["logical_processor_count"] = 0
        with self.assertRaisesRegex(PlatformRecordError, "expected an integer 1..4096"):
            validate_platform_payload(payload, check_attestation=False)

    # P17
    def test_configuration_digest(self):
        payload = make_lab_payload()
        configuration = {key: payload[key] for key in CONFIG_KEYS}
        expected = hashlib.sha256(CONFIG_DOMAIN + json.dumps(
            configuration, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")).hexdigest()
        self.assertEqual(configuration_digest(payload), expected)
        self.assertEqual(payload["x2apic_validation"]["configuration_sha256"], expected)
        self.assertEqual(CONFIG_DOMAIN, b"LAPISID-PLATFORM-CONFIG-V1\x00")
        reordered = dict(reversed(list(payload.items())))
        reordered["root_bridges"] = [dict(reversed(list(b.items()))) for b in payload["root_bridges"]]
        self.assertEqual(configuration_digest(reordered), expected)
        for key, value in (("record_id", "lab-platform-other"), ("sensitivity", "host-private"),
                           ("x2apic_validation", None)):
            with self.subTest(outside=key):
                changed = copy.deepcopy(payload)
                changed[key] = value
                self.assertEqual(configuration_digest(changed), expected)
        changes = {
            "firmware": lambda p: p["firmware"].__setitem__("firmware_sha256", "01" * 32),
            "acpi": lambda p: p["acpi"]["xsdt_signatures"].append("SSDT"),
            "root_bridges": lambda p: p["root_bridges"][0].__setitem__("bus_end", 254),
            "pnp0c02": lambda p: p["pnp0c02"]["io"][0].__setitem__("size", 3),
            "non_ram": lambda p: p["non_ram"]["gcd"][0].__setitem__("gcd_type", 4),
            "pci_functions": lambda p: p["pci_functions"][2].__setitem__("revision_id", 2),
            "hotplug_ports": lambda p: p.__setitem__("hotplug_ports", []),
            "tunnel_hosts": lambda p: p.__setitem__("tunnel_hosts", [
                {"segment": 0, "bus": 1, "device": 0, "function": 0}]),
        }
        self.assertEqual(set(changes), set(CONFIG_KEYS))
        for key, change in changes.items():
            with self.subTest(inside=key):
                changed = copy.deepcopy(payload)
                change(changed)
                self.assertNotEqual(configuration_digest(changed), expected)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "payload.json"
            path.write_text(json.dumps(reordered, indent=7), encoding="utf-8")
            result = run_tool("config-digest", str(path))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, expected + "\n")
            self.assertRegex(result.stdout, r"\A[0-9a-f]{64}\n\Z")
            self.assertEqual(result.stderr, "")
            # A payload whose attestation is stale or absent still has a digest.
            stale = copy.deepcopy(payload)
            stale["x2apic_validation"]["configuration_sha256"] = "00" * 32
            path.write_text(json.dumps(stale), encoding="utf-8")
            self.assertEqual(run_tool("config-digest", str(path)).stdout, expected + "\n")
            broken = copy.deepcopy(payload)
            broken["acpi"]["xsdt_signatures"] = []
            path.write_text(json.dumps(broken), encoding="utf-8")
            self.assert_cli_refused(run_tool("config-digest", str(path)), "invalid array size")

    # Review QT-4: no use for the digest of a real payload, so it is not printed.
    def test_config_digest_refuses_host_private(self):
        # Its help says so too (verification round 2, QF-7).
        result = run_tool("config-digest", "--help")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("A host-private payload is refused while a host-private record may carry no attestation",
                      " ".join(result.stdout.split()))
        self.assertNotIn("host-private scope) are not", " ".join(result.stdout.split()))
        real = host_private()
        attested = host_private()
        attested["x2apic_validation"] = {"validation_id": "lab-x2apic-test-v1", "logical_processor_count": 4,
                                         "configuration_sha256": "00" * 32}
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "payload.json"
            for name, payload in (("no attestation", real), ("placeholder", attested)):
                with self.subTest(payload=name):
                    path.write_text(json.dumps(payload), encoding="utf-8")
                    result = run_tool("config-digest", str(path))
                    self.assert_cli_refused(result, "config-digest: a host-private record carries no attestation")
                    self.assertIn("is not printed", result.stderr)
                    self.assertEqual(result.stdout, "")
                    self.assertNotIn(configuration_digest(payload), result.stderr)
            # The refusal lasts exactly as long as an attestation is refused.
            path.write_text(json.dumps(real), encoding="utf-8")
            with mock.patch.object(records, "C_COMPARED_PARTS", ATTESTED_PARTS):
                self.assertEqual(run_main("config-digest", str(path)), (0, configuration_digest(real) + "\n", ""))
            with mock.patch.object(records, "C_COMPARED_PARTS", ATTESTED_PARTS - {"cpu"}):
                code, out, err = run_main("config-digest", str(path))
                self.assertEqual((code, out), (2, ""))
                self.assertIn("carries no attestation", err)

    # P18
    def test_host_private(self):
        payload = host_private()
        payload["firmware"]["firmware_sha256"] = "00" * 32
        with self.assertRaisesRegex(PlatformRecordError, "requires a firmware digest"):
            validate_platform_payload(payload)
        payload = host_private()
        # TEST_KEY, the test's own copy of bytes 00h..1Fh, not the tool's
        # constant: the refusal must hold for the committed key (review QT-1).
        with self.assertRaisesRegex(PlatformRecordError, "refused under the public test key"):
            build_signed_record(payload, TEST_KEY, OTHER_KEY_ID)
        with self.assertRaisesRegex(PlatformRecordError, "refused under the public test key"):
            verify_platform_bundle(mac_bundle(payload, TEST_KEY, OTHER_KEY_ID), TEST_KEY, OTHER_KEY_ID)
        bundle = build_signed_record(payload, OTHER_KEY, OTHER_KEY_ID)
        self.assertEqual(verify_platform_bundle(bundle, OTHER_KEY, OTHER_KEY_ID), payload)
        synthetic = make_lab_payload()
        self.assertEqual(verify_platform_bundle(build_signed_record(synthetic, TEST_KEY, TEST_KEY_ID),
                                                TEST_KEY, TEST_KEY_ID), synthetic)
        # Two labels only: any other would escape both refusals above.
        for label in ("public", "Host-Private", "host-private ", "", None, 1):
            with self.subTest(sensitivity=label):
                self.assert_refused(lambda p, v=label: p.__setitem__("sensitivity", v), "$.sensitivity:")

    # Review QT-1: the committed key file is the public test key, and the
    # CLI refuses to sign or verify a host-private record under it.
    def test_public_test_key_is_the_committed_key(self):
        self.assertEqual(PUBLIC_TEST_KEY, TEST_KEY)
        self.assertEqual(load_platform_key(KEY_PATH), TEST_KEY)
        with tempfile.TemporaryDirectory() as folder:
            payload_path = Path(folder) / "payload.json"
            output_path = Path(folder) / "record.json"
            payload_path.write_text(json.dumps(host_private()), encoding="utf-8")
            result = run_tool("sign", str(payload_path), "--key-file", str(KEY_PATH), "--key-id", OTHER_KEY_ID,
                              "--output", str(output_path))
            self.assert_cli_refused(result, "refused under the public test key")
            self.assertEqual(sorted(os.listdir(folder)), ["payload.json"])
            bundle_path = Path(folder) / "bundle.json"
            bundle_path.write_text(json.dumps(mac_bundle(host_private(), TEST_KEY, OTHER_KEY_ID)), encoding="utf-8")
            result = run_tool("verify", str(bundle_path), "--key-file", str(KEY_PATH), "--key-id", OTHER_KEY_ID)
            self.assert_cli_refused(result, "refused under the public test key")

    # P19
    def test_cli_sign(self):
        with tempfile.TemporaryDirectory() as folder:
            payload_path = Path(folder) / "payload.json"
            output_path = Path(folder) / "nested" / "record.json"
            payload_path.write_text(json.dumps(make_lab_payload()), encoding="utf-8")
            command = ("sign", str(payload_path), "--key-file", str(KEY_PATH), "--key-id", TEST_KEY_ID,
                       "--output", str(output_path))
            result = run_tool(*command)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, f"[PASS] signed and verified platform record v1: {PASS_FIXTURE}\n")
            data = output_path.read_bytes()
            self.assertEqual(data, json_text(build_signed_record(make_lab_payload(), TEST_KEY,
                                                                 TEST_KEY_ID)).encode("utf-8"))
            self.assertNotIn(b"\r", data)
            self.assertTrue(data.endswith(b"}\n"))
            output_path.write_text("placeholder", encoding="utf-8")
            result = run_tool(*command)
            self.assert_cli_refused(result, "exists")
            self.assertEqual(output_path.read_text(encoding="utf-8"), "placeholder")
            self.assertIn("already exists; nothing was replaced", result.stderr)
            result = run_tool(*command, "--force")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(output_path.read_bytes(), data)
            # No temporary file stays behind (review QT-5).
            self.assertEqual(os.listdir(output_path.parent), ["record.json"])
            output_path.unlink()
            result = run_tool("sign", str(payload_path), "--key-file", str(KEY_PATH), "--output", str(output_path))
            self.assert_cli_refused(result, "sign requires --key-id")
            self.assertFalse(output_path.exists())
            broken = make_lab_payload()
            broken["pci_functions"][0]["vendor_id"] = 0
            payload_path.write_text(json.dumps(broken), encoding="utf-8")
            result = run_tool(*command)
            self.assert_cli_refused(result, "expected an integer 1..65534")
            self.assertFalse(output_path.exists())
            for result in (result, run_tool("verify", str(BUNDLE_PATH), "--key-file", str(KEY_PATH))):
                self.assertNotIn(TEST_KEY.hex(), result.stdout + result.stderr)
                self.assertNotIn(TEST_KEY.hex().upper(), result.stdout + result.stderr)

    # Review QT-5: a bundle is written complete or not at all; --force keeps
    # the old bundle until the new one is complete.
    def test_cli_sign_writes_complete_or_nothing(self):
        def disk_full(descriptor):
            raise OSError(28, "No space left on device (simulated)")
        disk_full_text = "[FAIL] [Errno 28] No space left on device (simulated)\n"
        expected = json_text(build_signed_record(make_lab_payload(), TEST_KEY, TEST_KEY_ID)).encode("utf-8")
        real_fsync, real_replace = os.fsync, os.replace
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            payload_path = folder / "payload.json"
            output_path = folder / "out" / "record.json"
            payload_path.write_text(json.dumps(make_lab_payload()), encoding="utf-8")
            command = ("sign", str(payload_path), "--key-file", str(KEY_PATH), "--key-id", TEST_KEY_ID,
                       "--output", str(output_path))
            with mock.patch.object(files.os, "fsync", disk_full):
                code, out, err = run_main(*command)
            self.assertEqual((code, out, err), (2, "", disk_full_text))
            self.assertEqual(os.listdir(output_path.parent), [])
            # The bytes are out of Python's buffer when fsync runs, and the
            # bundle takes its name only after that (verification round 2, F1).
            events = []

            def fsync_spy(descriptor):
                events.append(("fsync", os.fstat(descriptor).st_size))
                return real_fsync(descriptor)

            def replace_spy(source, target):
                events.append(("replace", Path(target).name))
                return real_replace(source, target)
            output_path.write_text("old bundle", encoding="utf-8")
            with mock.patch.object(files.os, "fsync", fsync_spy), \
                    mock.patch.object(files.os, "replace", replace_spy):
                self.assertEqual(run_main(*command, "--force")[0], 0)
            self.assertEqual(events, [("fsync", len(expected)), ("replace", "record.json")])
            self.assertEqual(output_path.read_bytes(), expected)
            output_path.write_text("old bundle", encoding="utf-8")
            for name, patcher, text in (
                    ("fsync", mock.patch.object(files.os, "fsync", disk_full), disk_full_text),
                    ("replace", mock.patch.object(files.os, "replace",
                                                  mock.Mock(side_effect=PermissionError(13, "held open"))),
                     "[FAIL] [Errno 13] held open\n"),
            ):
                with self.subTest(failure=name), patcher, mock.patch.object(files, "FILE_RETRY_PAUSE", 0):
                    code, out, err = run_main(*command, "--force")
                    self.assertEqual((code, out, err), (2, "", text))
                    self.assertEqual(output_path.read_text(encoding="utf-8"), "old bundle")
                    self.assertEqual(os.listdir(output_path.parent), ["record.json"])
            # An interrupt also leaves the old bundle and nothing else (F5),
            # and says so in one [FAIL] line, not in a traceback that names
            # folders (re-review RW-1).
            with mock.patch.object(files.os, "fsync", mock.Mock(side_effect=KeyboardInterrupt)):
                code, out, err = run_main(*command, "--force")
            self.assertEqual((code, out, err),
                             (2, "", "[FAIL] interrupted; --output is only ever written complete\n"))
            self.assertEqual(output_path.read_text(encoding="utf-8"), "old bundle")
            self.assertEqual(os.listdir(output_path.parent), ["record.json"])
            # A temporary file that cannot be removed is named in the [FAIL] line.
            with mock.patch.object(files.os, "fsync", disk_full), \
                    mock.patch.object(files, "discard", lambda path: False):
                code, out, err = run_main(*command, "--force")
            leftovers = [name for name in os.listdir(output_path.parent) if name != "record.json"]
            self.assertEqual(len(leftovers), 1)
            self.assertRegex(leftovers[0], r"\A\.lapisid-[0-9a-f]{32}\.tmp\Z")
            self.assertEqual(err, f"[FAIL] [Errno 28] No space left on device (simulated); the temporary file "
                                  f"{leftovers[0]} could not be removed; delete it\n")
            self.assertEqual(output_path.read_text(encoding="utf-8"), "old bundle")
            (output_path.parent / leftovers[0]).unlink()
            # One that was never created is not reported (verification
            # round 2, QF-2): only the error that stopped the run.
            real_open = os.open

            def refuse_temporary(name, *arguments, **keywords):
                if Path(name).name.startswith(".lapisid-"):
                    raise PermissionError(13, "Access is denied (simulated)")
                return real_open(name, *arguments, **keywords)
            with mock.patch.object(files.os, "open", refuse_temporary), \
                    mock.patch.object(files, "discard", lambda path: False):
                code, out, err = run_main(*command, "--force")
            self.assertEqual((code, out, err), (2, "", "[FAIL] [Errno 13] Access is denied (simulated)\n"))
            self.assertEqual(os.listdir(output_path.parent), ["record.json"])
            # Without --force the old bundle stays, and so does nothing else.
            code, out, err = run_main(*command)
            self.assertEqual(code, 2)
            self.assertEqual(err, "[FAIL] record.json already exists; nothing was replaced (--force replaces it)\n")
            self.assertEqual(os.listdir(output_path.parent), ["record.json"])
            # ... unless the temporary file cannot be removed, which is named.
            with mock.patch.object(files, "discard", lambda path: False):
                code, out, err = run_main(*command)
            leftovers = [name for name in os.listdir(output_path.parent) if name != "record.json"]
            self.assertEqual(len(leftovers), 1)
            self.assertEqual((code, err), (2, f"[FAIL] record.json already exists; nothing was replaced (--force "
                                              f"replaces it); the temporary file {leftovers[0]} could not be "
                                              f"removed; delete it\n"))
            (output_path.parent / leftovers[0]).unlink()
            self.assertEqual(run_main(*command, "--force")[0], 0)
            self.assertEqual(os.listdir(output_path.parent), ["record.json"])
            self.assertEqual(verify_platform_file(output_path, TEST_KEY, TEST_KEY_ID), make_lab_payload())

    # Verification round 2, QF-3, QF-4 and QF-6: --output must name a file,
    # and the temporary name does not grow with the output's.
    def test_cli_sign_output_names(self):
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            payload_path = folder / "payload.json"
            payload_path.write_text(json.dumps(make_lab_payload()), encoding="utf-8")
            (folder / "taken").mkdir()
            command = ("sign", str(payload_path), "--key-file", str(KEY_PATH), "--key-id", TEST_KEY_ID)
            refusals = [(".", "--output must name a file"), ("", "--output must name a file"),
                        ("..", "--output must name a file"), ("taken", "taken is a folder; --output must name a file")]
            # A trailing separator or '.' names a folder, not a file: pathlib
            # would drop it and write the file newdir (re-review RW-4).
            for output in ("newdir/", "newdir/.", "x/./y/.",
                           *(("newdir\\", "newdir\\.") if os.name == "nt" else ())):
                refusals.append((output, "--output must name a file"))
            if os.name == "nt":
                # Names Windows does not keep as given, refused before any
                # folder is made (review W5 and W8).
                for output in ("record.json:stream", "NUL", "nul.json", "COM1", "record.json.", "record.json ",
                               "record?.json", str(Path("sub") / "NUL")):
                    refusals.append((output, "--output must name a file"))
            for output, reason in refusals:
                for force in ((), ("--force",)):
                    with self.subTest(output=output, force=force):
                        result = subprocess.run([sys.executable, "-I", str(TOOL_PATH), *command, "--output", output,
                                                 *force], cwd=folder, text=True, encoding="utf-8",
                                                capture_output=True,
                                                stdin=subprocess.DEVNULL, timeout=120, check=False)
                        self.assert_cli_refused(result, reason)
                        self.assertEqual(result.stderr, f"[FAIL] {reason}\n")
                        self.assertEqual(sorted(os.listdir(folder)), ["payload.json", "taken"])
            created = []
            real_create = files.create_new

            def spy(name):
                created.append(Path(name).name)
                return real_create(name)
            short = folder / "r.json"
            longer = folder / ("r" * 150 + ".json")
            with mock.patch.object(files, "create_new", spy):
                for output in (short, longer):
                    self.assertEqual(run_main(*command, "--output", str(output))[0], 0)
            self.assertEqual(len(created), 2)
            for name in created:
                self.assertRegex(name, r"\A\.lapisid-[0-9a-f]{32}\.tmp\Z")
            self.assertEqual(sorted(os.listdir(folder)), sorted(["payload.json", "taken", short.name, longer.name]))

    # Ctrl+C ends in one [FAIL] line that names any leftover by its file
    # name, not in a traceback that names folders (re-review RW-1).
    def test_cli_interrupt_is_one_fail_line(self):
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            payload_path = folder / "payload.json"
            output_path = folder / "out" / "record.json"
            payload_path.write_text(json.dumps(make_lab_payload()), encoding="utf-8")
            output_path.parent.mkdir()
            output_path.write_text("old bundle", encoding="utf-8")
            sign = ("sign", str(payload_path), "--key-file", str(KEY_PATH), "--key-id", TEST_KEY_ID,
                    "--output", str(output_path), "--force")
            pauses = []

            def pause(seconds):
                pauses.append(seconds)
                if len(pauses) == 1:
                    raise KeyboardInterrupt  # in the first pause after the hold

            def held(path, *arguments, **keywords):
                raise PermissionError(13, "held open (simulated)")
            # A reader holds the new file: the swap and the removal fail.
            with mock.patch.object(files.os, "replace", mock.Mock(side_effect=PermissionError(13, "held open"))), \
                    mock.patch.object(files.time, "sleep", pause), \
                    mock.patch.object(files.Path, "unlink", held):
                code, out, err = run_main(*sign)
            leftovers = [name for name in os.listdir(output_path.parent) if name != "record.json"]
            self.assertEqual(len(leftovers), 1)
            self.assertRegex(leftovers[0], r"\A\.lapisid-[0-9a-f]{32}\.tmp\Z")
            self.assertEqual((code, out, err), (2, "", "[FAIL] interrupted; --output is only ever written complete; "
                                                       f"the temporary file {leftovers[0]} could not be removed; "
                                                       "delete it\n"))
            self.assertEqual(len(pauses), files.FILE_RETRIES)  # one in the swap, the rest in the removal
            self.assertEqual(output_path.read_text(encoding="utf-8"), "old bundle")
            (output_path.parent / leftovers[0]).unlink()
            # verify and config-digest write nothing.
            with mock.patch.object(records, "verify_platform_file", mock.Mock(side_effect=KeyboardInterrupt)):
                self.assertEqual(run_main("verify", str(BUNDLE_PATH), "--key-file", str(KEY_PATH)),
                                 (2, "", "[FAIL] interrupted\n"))
            with mock.patch.object(records, "read_utf8_json", mock.Mock(side_effect=KeyboardInterrupt)):
                self.assertEqual(run_main("config-digest", str(payload_path)), (2, "", "[FAIL] interrupted\n"))
            self.assertEqual(sorted(os.listdir(folder)), ["out", "payload.json"])
            self.assertEqual(os.listdir(output_path.parent), ["record.json"])

    def test_cli_interrupt_names_every_leftover(self):
        # Final review FC-2: a Ctrl+C during a later cleanup carries its own
        # leftover's note; the failure it replaced, with the note of a
        # partial file under the final name (the POSIX fallback), is its
        # context. The line names both, and does not claim that --output is
        # only ever written complete.
        temp_note = "the temporary file .lapisid-0.tmp could not be removed; delete it"
        partial_note = "the partial file record.json could not be removed; delete it"

        def interrupted(*arguments, **keywords):
            failure = OSError(errno.ENOSPC, "No space left on device (simulated)")
            failure.add_note(partial_note)
            interrupt = KeyboardInterrupt()
            interrupt.add_note(temp_note)
            try:
                raise failure
            except OSError:
                raise interrupt
        with tempfile.TemporaryDirectory() as folder:
            payload_path = Path(folder) / "payload.json"
            payload_path.write_text(json.dumps(make_lab_payload()), encoding="utf-8")
            with mock.patch.object(records, "write_new_file", interrupted):
                self.assertEqual(run_main("sign", str(payload_path), "--key-file", str(KEY_PATH), "--key-id",
                                          TEST_KEY_ID, "--output", str(Path(folder) / "record.json")),
                                 (2, "", f"[FAIL] interrupted; {temp_note}; {partial_note}\n"))

    def test_cli_interrupt_in_the_fail_line_keeps_the_leftover(self):
        # Fix review FX-C-3, FX-T-6: a Ctrl+C while main's handler prints
        # the [FAIL] line of a failed write escapes main. The hook's line
        # still names the leftover that the failure, the interrupt's
        # context, reported.
        failed = OSError(errno.ENOSPC, "No space left on device (simulated)")
        note = "the temporary file .lapisid-0.tmp could not be removed; delete it"
        with tempfile.TemporaryDirectory() as folder:
            payload_path = Path(folder) / "payload.json"
            payload_path.write_text(json.dumps(make_lab_payload()), encoding="utf-8")
            sign = ("sign", str(payload_path), "--key-file", str(KEY_PATH), "--key-id", TEST_KEY_ID,
                    "--output", str(Path(folder) / "record.json"))
            noted = ("--noted-failure", "write_new_file")
            result = run_probe("none", *sign, options=noted)
            self.assertEqual((result.returncode, result.stdout, result.stderr),
                             (2, "", f"[FAIL] {failed}; {note}\n"))
            result = run_probe("call:fail_line", *sign, options=noted)
            self.assertEqual((result.returncode, result.stdout, result.stderr),
                             (2, "", f"[FAIL] interrupted; {note}\n"))
            self.assertEqual(os.listdir(folder), ["payload.json"])

    # Final review FC-1: a Ctrl+C outside main's try, while the tool loads
    # or parses its arguments or once it printed its last line, ends in one
    # [FAIL] line and exit 2 (the tool's _interrupted hook, WR22), not in a
    # traceback whose frames name the folders of the tool and of Python.
    # Any other uncaught error still ends in a traceback.
    def test_cli_interrupt_outside_main_is_one_fail_line(self):
        verify = ("verify", str(BUNDLE_PATH), "--key-file", str(KEY_PATH))
        passed = f"[PASS] authenticated platform record v1: {PASS_FIXTURE}\n"
        result = run_probe("none", *verify)
        self.assertEqual((result.returncode, result.stdout, result.stderr), (0, passed, ""))
        # argparse is the tool's first standard-library import: the hook is
        # in place before it (fix review FX-T-1).
        for point in ("import:argparse", "import:lapisid_profiles", "import:lapisid_files", "call:parse_args"):
            with self.subTest(point=point):
                result = run_probe(point, *verify)
                self.assertEqual((result.returncode, result.stdout, result.stderr),
                                 (2, "", "[FAIL] interrupted\n"))
        # Once the [PASS] line is printed, that line still holds; the run
        # ends in exit 2, with the [FAIL] line last on one pipe too.
        result = run_probe("creturn:main.print", *verify)
        self.assertEqual((result.returncode, result.stdout, result.stderr), (2, passed, "[FAIL] interrupted\n"))
        result = run_probe("creturn:main.print", *verify, merged=True)
        self.assertEqual((result.returncode, result.stdout), (2, passed + "[FAIL] interrupted\n"))
        # Started from python -c, Python does not flush stdout first; the
        # hook does (run 33i, H4).
        result = run_probe("creturn:main.print", *verify, merged=True, from_c=True)
        self.assertEqual((result.returncode, result.stdout), (2, passed + "[FAIL] interrupted\n"))
        result = run_probe("error:parse_args", *verify)
        self.assertEqual((result.returncode, result.stdout), (1, ""))
        self.assertTrue(result.stderr.startswith("Traceback (most recent call last):"), result.stderr)
        self.assertTrue(result.stderr.endswith("RuntimeError: simulated error, not an interrupt\n"), result.stderr)
        self.assertNotIn("[FAIL]", result.stderr)
        # config-digest prints its digest inside main's try (final review
        # FD-17): a Ctrl+C once it is printed ends in exit 2 with one [FAIL]
        # line after the digest. Main's handler and the hook print the same
        # line, so the run cannot tell them apart (fix review FX-T-9); main
        # itself, run here, must catch it, or run_main fails the test.
        with tempfile.TemporaryDirectory() as folder:
            payload_path = Path(folder) / "payload.json"
            payload_path.write_text(json.dumps(make_lab_payload()), encoding="utf-8")
            digest = run_tool("config-digest", str(payload_path))
            self.assertEqual(digest.returncode, 0, digest.stderr)
            result = run_probe("creturn:main.print", "config-digest", str(payload_path))
            # On one pipe, and with the reader of stdout gone: main's handler
            # flushes stdout first, and points a stdout without a reader at
            # the null device (writer review FY-C-1).
            merged = run_probe("creturn:main.print", "config-digest", str(payload_path), merged=True)
            read_end, write_end = os.pipe()
            os.close(read_end)
            try:
                gone = run_probe("creturn:main.print", "config-digest", str(payload_path), stdout=write_end)
            finally:
                os.close(write_end)
            printed = []

            def print_then_interrupt(*arguments, **keywords):
                print(*arguments, **keywords)
                printed.append(arguments)
                if len(printed) == 1:
                    raise KeyboardInterrupt
            with mock.patch.object(records, "print", print_then_interrupt, create=True):
                in_process = run_main("config-digest", str(payload_path))
        self.assertEqual((result.returncode, result.stdout, result.stderr),
                         (2, digest.stdout, "[FAIL] interrupted\n"))
        self.assertEqual((merged.returncode, merged.stdout), (2, digest.stdout + "[FAIL] interrupted\n"))
        self.assertEqual((gone.returncode, gone.stderr), (2, "[FAIL] interrupted\n"))
        self.assertEqual(in_process, (2, digest.stdout, "[FAIL] interrupted\n"))

    def test_cli_interrupt_hook_survives_its_own_failures(self):
        # Fix review FX-C-2, FX-C-3, FX-T-3; writer review FY-C-2, FY-T-1:
        # the hook's own steps can fail. stdout is None; a second Ctrl+C
        # stops the flush, the fileno() after a failed flush, the reading of
        # the notes or the print of the line; or the reader of stdout is
        # gone (the read end of the pipe is closed before the run). Each run
        # still ends in exit 2, with no traceback naming folders and no
        # message of Python's own exit; only an interrupt in the print loses
        # the line. A fault that never fired would add the probe's own line.
        # The runs at parse_args come before anything is printed: a real
        # flush with nothing buffered does not fail, even with the reader
        # gone, so --fileno-interrupts there only reaches the redirect. The
        # runs at the end, with a line buffered, show what Python's exit
        # does next (writer review WZ-T-1).
        verify = ("verify", str(BUNDLE_PATH), "--key-file", str(KEY_PATH))
        for option, line in HOOK_FAULTS:
            with self.subTest(option=option):
                result = run_probe("call:parse_args", *verify, options=(option,))
                self.assertEqual((result.returncode, result.stdout, result.stderr), (2, "", line))
        read_end, write_end = os.pipe()
        os.close(read_end)
        try:
            result = run_probe("creturn:main.print", *verify, stdout=write_end)
        finally:
            os.close(write_end)
        self.assertEqual((result.returncode, result.stderr), (2, "[FAIL] interrupted\n"))
        # A line buffered and the reader gone, the one state where the
        # hook's flush fails: a second Ctrl+C as its redirect asks for the
        # descriptor leaves stdout unredirected, and the hook drops it, so
        # that Python's exit does not flush it again and end in exit 120
        # (writer review WZ-C-1, WZ-T-1).
        read_end, write_end = os.pipe()
        os.close(read_end)
        try:
            result = run_probe("creturn:main.print", *verify, options=("--fileno-interrupts",), stdout=write_end)
        finally:
            os.close(write_end)
        self.assertEqual((result.returncode, result.stderr), (2, "[FAIL] interrupted\n"))
        # A second Ctrl+C in the flush itself, with a line buffered and the
        # reader there: the line stays for Python's exit, which writes it.
        passed = run_tool(*verify)
        self.assertEqual(passed.returncode, 0, passed.stderr)
        result = run_probe("creturn:main.print", *verify, options=("--flush-interrupts",))
        self.assertEqual((result.returncode, result.stdout, result.stderr), (2, passed.stdout, "[FAIL] interrupted\n"))

    def test_cli_force_help_says_the_bundle_is_replaced(self):
        # Re-review RW-8: --force replaces the file; it is not written
        # through. Whitespace is dropped because argparse wraps the help.
        result = run_tool("sign", "--help")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("".join(("replace the output bundle with a new file; a symbolic or hard link to it is "
                               "replaced, not written through; on POSIX the new file takes the old mode and a "
                               "read-only bundle is replaced too (Windows refuses it)").split()),
                      "".join(result.stdout.split()))

    # A missing input is named by its file name alone: the folder can hold
    # the account name (review W2 of docs/18 section 26).
    def test_cli_missing_input_names_the_file(self):
        with tempfile.TemporaryDirectory() as folder:
            missing = str(Path(folder) / "missing.json")
            for command in (("verify", missing, "--key-file", str(KEY_PATH), "--key-id", TEST_KEY_ID),
                            ("sign", missing, "--key-file", str(KEY_PATH), "--key-id", TEST_KEY_ID,
                             "--output", str(Path(folder) / "out.json"))):
                with self.subTest(command=command[0]):
                    result = run_tool(*command)
                    self.assertEqual((result.returncode, result.stderr),
                                     (2, "[FAIL] [Errno 2] No such file or directory: 'missing.json'\n"))
                    self.assertNotIn(Path(folder).name, result.stdout + result.stderr)
            self.assertEqual(os.listdir(folder), [])

    # A name up to the 255-character limit of one path component is written:
    # the old temporary name added 38 characters to it (QF-3).
    def test_cli_sign_long_output_name(self):
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            payload_path = folder / "payload.json"
            payload_path.write_text(json.dumps(make_lab_payload()), encoding="utf-8")
            command = ("sign", str(payload_path), "--key-file", str(KEY_PATH), "--key-id", TEST_KEY_ID)
            name = "r" * 250 + ".json"
            try:
                (folder / name).write_bytes(b"")
                (folder / name).unlink()
            except OSError:
                self.skipTest("this filesystem or path length refuses a 255-character file name")
            self.assertEqual(run_main(*command, "--output", str(folder / name))[0], 0)
            self.assertEqual(verify_platform_file(folder / name, TEST_KEY, TEST_KEY_ID), make_lab_payload())

    # files.create_new opens through a functools.partial of os.open: C code
    # from the file's creation until a stream owns its descriptor, so an
    # interrupt raised on return drops the stream, which closes the file
    # and leaves it removable (Windows refuses to delete an open file). A
    # Python opener or os.open plus os.fdopen would lose the descriptor.
    def test_create_new_opens_through_a_c_opener(self):
        calls = []
        real_open = open

        def spy(path, mode, opener=None):
            calls.append((mode, opener))
            return real_open(path, mode, opener=opener)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "new.tmp"
            with mock.patch.object(files, "open", spy, create=True):
                with files.create_new(path) as stream:
                    stream.write(b"x")
            self.assertEqual(path.read_bytes(), b"x")
            self.assertEqual(len(calls), 1)
            mode, opener = calls[0]
            self.assertEqual(mode, "xb")
            self.assertIs(type(opener), functools.partial)
            self.assertIs(opener.func, os.open)
            self.assertEqual((opener.args, opener.keywords), ((), {"mode": 0o600}))
            # An interrupt on return from create_new: the dropped stream has
            # closed the file, so it can be removed at once.
            def interrupted(name):
                files.create_new(name)
                raise KeyboardInterrupt
            with warnings.catch_warnings():
                # The dropped stream warns that it was never closed: expected.
                warnings.simplefilter("ignore", ResourceWarning)
                with self.assertRaises(KeyboardInterrupt):
                    interrupted(Path(folder) / "dropped.tmp")
            (Path(folder) / "dropped.tmp").unlink()
            self.assertEqual(sorted(os.listdir(folder)), ["new.tmp"])
            # The same interrupt inside the writer: the temporary file is
            # removed at once, so no file and no note are left. (The round
            # 2 code lost the descriptor when the interrupt came as os.open
            # returned, outside its try: the file stayed open and could not
            # be removed on Windows; docs/18 section 26.4.)
            def open_then_interrupt(path, mode, opener=None):
                real_open(path, mode, opener=opener)
                raise KeyboardInterrupt
            with mock.patch.object(files, "open", open_then_interrupt, create=True), warnings.catch_warnings():
                warnings.simplefilter("ignore", ResourceWarning)
                with self.assertRaises(KeyboardInterrupt) as caught:
                    files.write_new_file(Path(folder) / "out.json", b"{}", PlatformRecordError)
            self.assertEqual(getattr(caught.exception, "__notes__", []), [])
            self.assertEqual(sorted(os.listdir(folder)), ["new.tmp"])

    # Verification round 2, tests F2, QF-1 and QF-5: the POSIX branch, run
    # here with os.name "posix" whatever the host (NTFS has hard links too).
    def test_cli_sign_posix_publish(self):
        real_open = os.open
        real_fsync = os.fsync
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            payload_path = folder / "payload.json"
            output_path = folder / "record.json"
            payload_path.write_text(json.dumps(make_lab_payload()), encoding="utf-8")
            command = ("sign", str(payload_path), "--key-file", str(KEY_PATH), "--key-id", TEST_KEY_ID,
                       "--output", str(output_path))
            expected = json_text(build_signed_record(make_lab_payload(), TEST_KEY, TEST_KEY_ID)).encode("utf-8")

            def listing():
                return sorted(os.listdir(folder))
            # A new bundle: created 0600, exclusively, then linked.
            posix = PosixOs(open=real_open, link=os.link, replace=os.replace, chmod=os.chmod)
            with mock.patch.object(files, "os", posix):
                self.assertEqual(run_main(*command)[0], 0)
            opens = [(arguments, keywords) for name, arguments, keywords in posix.calls if name == "open"]
            self.assertEqual(len(opens), 1)
            flags, mode = opens[0][0][1], opens[0][1]["mode"]
            self.assertEqual(flags & (os.O_CREAT | os.O_EXCL | os.O_WRONLY), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            self.assertEqual(mode, 0o600)
            self.assertEqual([name for name, _, _ in posix.calls if name in ("link", "replace", "chmod")], ["link"])
            self.assertEqual(output_path.read_bytes(), expected)
            self.assertEqual(listing(), ["payload.json", "record.json"])
            # An existing bundle is never replaced without --force.
            output_path.write_text("old bundle", encoding="utf-8")
            with mock.patch.object(files, "os", PosixOs()):
                code, out, err = run_main(*command)
            self.assertEqual((code, err), (2, "[FAIL] record.json already exists; nothing was replaced "
                                              "(--force replaces it)\n"))
            self.assertEqual(output_path.read_text(encoding="utf-8"), "old bundle")
            self.assertEqual(listing(), ["payload.json", "record.json"])
            # --force gives the new bundle the old one's mode, then replaces
            # it. Windows reads 0o666 for both files, so the old mode comes
            # from a stat override (review T4): only keep_mode asks for one.
            posix = PosixOs(stat=lambda name: os.stat_result((0o100640,) + (0,) * 9),
                            chmod=lambda name, mode: None, replace=os.replace, link=os.link)
            with mock.patch.object(files, "os", posix):
                self.assertEqual(run_main(*command, "--force")[0], 0)
            moves = [(name, arguments) for name, arguments, _ in posix.calls]
            self.assertEqual([name for name, _ in moves], ["stat", "chmod", "replace"])
            self.assertEqual(Path(moves[0][1][0]), output_path)
            self.assertEqual(moves[1][1][1], 0o640)
            self.assertEqual(Path(moves[1][1][0]), Path(moves[2][1][0]))
            self.assertEqual(output_path.read_bytes(), expected)
            self.assertEqual(listing(), ["payload.json", "record.json"])
            # --force to a free name: replaced into place, no mode to keep
            # (review T3).
            output_path.unlink()
            posix = PosixOs(chmod=lambda name, mode: None, replace=os.replace, link=os.link)
            with mock.patch.object(files, "os", posix):
                self.assertEqual(run_main(*command, "--force")[0], 0)
            self.assertEqual([name for name, _, _ in posix.calls], ["replace"])
            self.assertEqual(output_path.read_bytes(), expected)
            self.assertEqual(listing(), ["payload.json", "record.json"])
            # A filesystem without hard links (QF-5): the bytes go to a file
            # created only if the name is free, and reach the disk complete
            # before and after they get the name (review T5 and T7: the
            # errnos are listed here, not taken from the module).
            for number in sorted({errno.EPERM, errno.ENOTSUP, errno.EOPNOTSUPP}):
                def no_links(source, target, number=number):
                    raise OSError(number, os.strerror(number))
                sizes = []

                def fsync_size(descriptor, sizes=sizes):
                    sizes.append(os.fstat(descriptor).st_size)
                    return real_fsync(descriptor)
                output_path.unlink()
                with self.subTest(errno=number), \
                        mock.patch.object(files, "os", PosixOs(link=no_links, fsync=fsync_size)):
                    self.assertEqual(run_main(*command)[0], 0)
                    self.assertEqual(sizes, [len(expected), len(expected)])
                    self.assertEqual(output_path.read_bytes(), expected)
                    self.assertEqual(listing(), ["payload.json", "record.json"])
                    code, out, err = run_main(*command)
                    self.assertEqual((code, err), (2, "[FAIL] record.json already exists; nothing was replaced "
                                                      "(--force replaces it)\n"))
                    self.assertEqual(output_path.read_bytes(), expected)
                    self.assertEqual(listing(), ["payload.json", "record.json"])
            # A failed write there leaves no partial bundle.
            output_path.unlink()
            fsyncs = []

            def second_fsync_fails(descriptor):
                fsyncs.append(descriptor)
                if len(fsyncs) == 2:
                    raise OSError(28, "No space left on device (simulated)")
                return real_fsync(descriptor)
            def no_hard_links(source, target):
                raise OSError(errno.EPERM, "no hard links (simulated)")
            with mock.patch.object(files, "os", PosixOs(link=no_hard_links, fsync=second_fsync_fails)):
                code, out, err = run_main(*command)
            self.assertEqual((code, err), (2, "[FAIL] [Errno 28] No space left on device (simulated)\n"))
            self.assertEqual(listing(), ["payload.json"])
            # A partial bundle that cannot be removed is named, and so is the
            # temporary file (review T7).
            fsyncs.clear()
            with mock.patch.object(files, "os", PosixOs(link=no_hard_links, fsync=second_fsync_fails)), \
                    mock.patch.object(files, "discard", return_value=False):
                code, out, err = run_main(*command)
            self.assertEqual(code, 2)
            self.assertRegex(err, r"\A\[FAIL\] \[Errno 28\] No space left on device \(simulated\); "
                                  r"the partial file record\.json could not be removed; delete it; "
                                  r"the temporary file (\.lapisid-[0-9a-f]{32}\.tmp) could not be removed; "
                                  r"delete it\n\Z")
            leftover = re.search(r"\.lapisid-[0-9a-f]{32}\.tmp", err).group(0)
            self.assertEqual(listing(), sorted([leftover, "payload.json", "record.json"]))
            for name in (leftover, "record.json"):
                (folder / name).unlink()
            # Any other link error is reported as it is, and nothing stays.
            def io_error(source, target):
                raise OSError(errno.EIO, "I/O error (simulated)")
            with mock.patch.object(files, "os", PosixOs(link=io_error)):
                code, out, err = run_main(*command)
            self.assertEqual((code, err), (2, "[FAIL] [Errno 5] I/O error (simulated)\n"))
            self.assertEqual(listing(), ["payload.json"])

    # Windows refuses a rename while another process holds the file open
    # without FILE_SHARE_DELETE (an antivirus or indexer read), usually for
    # less than a second: sign tries FILE_RETRIES times in all.
    def test_sign_retries_a_sharing_violation(self):
        self.assertEqual((files.FILE_RETRIES, files.FILE_RETRY_PAUSE), (10, 0.1))
        real_replace, real_rename, real_unlink = os.replace, os.rename, os.unlink
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            payload_path = folder / "payload.json"
            output_path = folder / "record.json"
            payload_path.write_text(json.dumps(make_lab_payload()), encoding="utf-8")
            command = ("sign", str(payload_path), "--key-file", str(KEY_PATH), "--key-id", TEST_KEY_ID,
                       "--output", str(output_path))
            moves = [("replace", real_replace, ("--force",), True)]
            if os.name == "nt":
                moves.append(("rename", real_rename, (), False))
            for name, real, force, old_present in moves:
                for refusals, code in ((files.FILE_RETRIES - 1, 0), (files.FILE_RETRIES, 2)):
                    calls, pauses = [], []

                    def held_open(source, target, refusals=refusals, calls=calls, real=real):
                        calls.append(target)
                        if len(calls) <= refusals:
                            raise PermissionError(13, "held open (simulated)")
                        return real(source, target)
                    if old_present:
                        output_path.write_text("old bundle", encoding="utf-8")
                    elif output_path.exists():
                        output_path.unlink()
                    with self.subTest(move=name, refusals=refusals), mock.patch.object(files.os, name, held_open), \
                            mock.patch.object(files.time, "sleep", pauses.append):
                        self.assertEqual(run_main(*command, *force)[0], code)
                        self.assertEqual(len(calls), files.FILE_RETRIES)
                        # One pause of FILE_RETRY_PAUSE between two attempts.
                        self.assertEqual(pauses, [0.1] * (files.FILE_RETRIES - 1))
                        if code == 0:
                            self.assertEqual(sorted(os.listdir(folder)), ["payload.json", "record.json"])
                            self.assertEqual(verify_platform_file(output_path, TEST_KEY, TEST_KEY_ID),
                                             make_lab_payload())
                        elif old_present:
                            self.assertEqual(sorted(os.listdir(folder)), ["payload.json", "record.json"])
                            self.assertEqual(output_path.read_text(encoding="utf-8"), "old bundle")
                        else:
                            self.assertEqual(sorted(os.listdir(folder)), ["payload.json"])
            # The temporary file's removal after a failure is retried the same way.
            output_path.write_text("old bundle", encoding="utf-8")
            for refusals, leftover in ((files.FILE_RETRIES - 1, False), (files.FILE_RETRIES, True)):
                calls = []

                def held_unlink(target, *arguments, refusals=refusals, calls=calls, **keywords):
                    if Path(target).name.startswith(".lapisid-"):
                        calls.append(target)
                        if len(calls) <= refusals:
                            raise PermissionError(13, "held open (simulated)")
                    return real_unlink(target, *arguments, **keywords)
                with self.subTest(unlink_refusals=refusals), \
                        mock.patch.object(files.os, "fsync", mock.Mock(side_effect=OSError(28, "disk full"))), \
                        mock.patch.object(files.os, "unlink", held_unlink), \
                        mock.patch.object(files.time, "sleep", lambda seconds: None):
                    code, out, err = run_main(*command, "--force")
                self.assertEqual(code, 2)
                self.assertEqual(len(calls), files.FILE_RETRIES)
                left = sorted(name for name in os.listdir(folder) if name.startswith(".lapisid-"))
                self.assertEqual(len(left), 1 if leftover else 0)
                if leftover:
                    self.assertEqual(err, f"[FAIL] [Errno 28] disk full; the temporary file {left[0]} could not be "
                                          f"removed; delete it\n")
                    (folder / left[0]).unlink()
                else:
                    self.assertEqual(err, "[FAIL] [Errno 28] disk full\n")
                self.assertEqual(output_path.read_text(encoding="utf-8"), "old bundle")

    # Review QT-6: every bounded integer of the schema, read from the schema,
    # is refused one step outside its bounds and accepted at them.
    def test_schema_integer_bounds(self):
        schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))

        def field(owner, name):
            return lambda p, v: owner(p).__setitem__(name, v)

        def single(owner, key, base, size, **extra):
            return lambda p, v: owner(p).__setitem__(key, [dict({"base": base(v), "size": size(v)}, **extra)])

        def ranges(owner, key, **extra):
            return {".base": single(owner, key, lambda v: v, lambda v: 1, **extra),
                    ".size": single(owner, key, lambda v: 0, lambda v: v, **extra)}

        def world(name):
            return lambda p, v: bdf_world(p, **{name: v})

        def after_world(target, name):
            return lambda p, v: (bdf_world(p), target(p).__setitem__(name, v))

        def page_ranges():
            return {".base": single(lambda p: p["non_ram"], "memory_map", lambda v: v, lambda v: 0x1000, type=0),
                    ".size": single(lambda p: p["non_ram"], "memory_map", lambda v: 0, lambda v: v, type=0)}

        root = lambda p: p["root_bridges"][0]
        function = lambda p: p["pci_functions"][0]
        # location: [(where the value goes for a refusal, where it goes when
        # it is accepted, the path the refusal names)]
        placements = {}
        for suffix, place in ranges(lambda p: p["root_bridges"][0], "memory_windows").items():
            placements.setdefault("#range" + suffix, []).append((place, place, "root_bridges[0].memory_windows[0]"))
        for suffix, place in ranges(lambda p: p["pnp0c02"], "memory").items():
            placements.setdefault("#range" + suffix, []).append((place, place, "pnp0c02.memory[0]"))
        for suffix, place in ranges(lambda p: p["root_bridges"][0], "io_windows").items():
            placements.setdefault("#ioRange" + suffix, []).append((place, place, "root_bridges[0].io_windows[0]"))
        for suffix, place in ranges(lambda p: p["pnp0c02"], "io").items():
            placements.setdefault("#ioRange" + suffix, []).append((place, place, "pnp0c02.io[0]"))
        for suffix, place in page_ranges().items():
            placements.setdefault("#typedRange" + suffix, []).append((place, place, "non_ram.memory_map[0]"))
        for suffix, place in ranges(lambda p: p["non_ram"], "gcd", gcd_type=1).items():
            placements.setdefault("#gcdRange" + suffix, []).append((place, place, "non_ram.gcd[0]"))
        for name in ("segment", "bus", "device", "function"):
            for listed in ("hotplug_ports", "tunnel_hosts"):
                placements.setdefault(f"#bdf.{name}", []).append(
                    (after_world(lambda p, listed=listed: p[listed][0], name), world(name), f"{listed}[0].{name}"))
            placements[f"#pciFunction.{name}"] = [(after_world(function, name), world(name),
                                                   f"pci_functions[0].{name}")]
        for name in ("vendor_id", "device_id", "class_code", "revision_id", "header_type"):
            placements[f"#pciFunction.{name}"] = [(field(function, name), field(function, name),
                                                   f"pci_functions[0].{name}")]
        placements["#payload.root_bridges[].segment"] = [(field(root, "segment"), world("segment"),
                                                          "root_bridges[0].segment")]
        placements["#payload.root_bridges[].bus_start"] = [(
            field(root, "bus_start"),
            lambda p, v: (bdf_world(p, bus=v), root(p).__setitem__("bus_start", v)), "root_bridges[0].bus_start")]
        placements["#payload.root_bridges[].bus_end"] = [(
            field(root, "bus_end"),
            lambda p, v: (bdf_world(p, bus=v), root(p).__setitem__("bus_end", v)), "root_bridges[0].bus_end")]
        placements["#payload.x2apic_validation.logical_processor_count"] = [(
            field(lambda p: p["x2apic_validation"], "logical_processor_count"),
            field(lambda p: p["x2apic_validation"], "logical_processor_count"),
            "x2apic_validation.logical_processor_count")]
        bounds = integer_fields(schema)
        self.assertEqual(set(placements), set(bounds))
        self.assertEqual(len(bounds), 25)
        # Header layout 7Fh is no PCI layout (test_pci_inventory): FFh is
        # refused by that rule, so the highest accepted value is 82h.
        refused_at = {("#pciFunction.header_type", 255): "layout must be 0, 1 or 2"}
        for location, (low, high, step) in sorted(bounds.items()):
            for refuse, accept, path in placements[location]:
                outside = [low - 1, high + 1] + ([low + 1, low + step // 2, high + step] if step > 1 else [])
                for value in outside:
                    with self.subTest(location=location, path=path, refused=value):
                        self.assert_refused(lambda p, v=value, f=refuse: f(p, v), path)
                for value in (low, high) + ((low + step,) if step > 1 else ()):
                    with self.subTest(location=location, path=path, accepted=value):
                        reason = refused_at.get((location, value))
                        if reason is None:
                            self.assert_accepted(lambda p, v=value, f=accept: f(p, v))
                        else:
                            self.assert_refused(lambda p, v=value, f=accept: f(p, v), reason)
        self.assert_accepted(lambda p: function(p).__setitem__("header_type", 0x82))

    # Review QT-6: record_id is the one free-text field; its pattern keeps it
    # ASCII and free of names.
    def test_record_id(self):
        for record_id in ("platform-1", "lab-X", "lab-a", "lab-" + "a" * 57, "lab-pc name", "lab-\u00e91",
                          "lab_ab", "Lab-ab", "lab-ab\n", ""):
            with self.subTest(refused=record_id):
                self.assert_refused(lambda p, v=record_id: p.__setitem__("record_id", v),
                                    "$.record_id: invalid string format")
        for record_id in ("lab-ab", "lab-" + "a" * 56, "lab-0-9"):
            with self.subTest(accepted=record_id):
                self.assert_accepted(lambda p, v=record_id: p.__setitem__("record_id", v))
        self.assert_refused(lambda p: p.__setitem__("record_id", 1), "$.record_id: wrong JSON type")

    # P20
    def test_reader_strictness(self):
        text = BUNDLE_PATH.read_bytes().decode("utf-8")
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "bundle.json"
            path.write_text(text.replace('"schema_version": 1,', '"schema_version": 1, "schema_version": 1,', 1),
                            encoding="utf-8")
            with self.assertRaisesRegex(PlatformRecordError, "duplicate JSON object key"):
                verify_platform_file(path, TEST_KEY, TEST_KEY_ID)
            path.write_text(text, encoding="utf-16")
            with self.assertRaisesRegex(PlatformRecordError, "UTF-16/UTF-32 file refused"):
                verify_platform_file(path, TEST_KEY, TEST_KEY_ID)
            path.write_bytes(text.encode("utf-8").replace(b'"FACP"', b'"FAC\xff"', 1))
            with self.assertRaisesRegex(PlatformRecordError, "not valid UTF-8"):
                verify_platform_file(path, TEST_KEY, TEST_KEY_ID)

    # P21
    def test_canonical_form(self):
        document = json.loads(BUNDLE_PATH.read_text(encoding="utf-8"))
        reordered = {
            "authentication": dict(reversed(list(document["authentication"].items()))),
            "payload": dict(reversed(list(document["payload"].items()))),
            "schema_version": 1,
        }
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "bundle.json"
            path.write_text(json.dumps(reordered, indent=None, separators=(", ", ": ")), encoding="utf-8")
            self.assertEqual(verify_platform_file(path, TEST_KEY, TEST_KEY_ID), make_lab_payload())
        self.assertEqual(payload_mac(reordered["payload"], TEST_KEY), document["authentication"]["mac"])

    # P22
    def test_constants_match_c(self):
        self.assertEqual(XSDT_MAX, c_define("src/firmware/acpi/acpi_tables.h", "LAPISID_ACPI_TABLE_MAX"))
        self.assertEqual(LP_MAX_COUNT, c_define("src/vmm/core/lp_state.h", "LAPISID_LP_MAX_COUNT"))
        header = (ROOT / "src/firmware/platform_record/platform_record.h").read_text(encoding="utf-8")
        self.assertIn("#define LAPISID_PLATFORM_RECORD_XSDT_MAX LAPISID_ACPI_TABLE_MAX\n", header)
        self.assertEqual(IOMMU_SIGNATURES, c_signature_table("iommu_signatures"))
        self.assertEqual(HEADERLESS_SIGNATURES, c_signature_table("headerless_signatures"))
        self.assertEqual(c_signature_table("tpm_signatures"), {"TPM2", "TCPA"})
        self.assertNotEqual(AUTH_DOMAIN, CPU_AUTH_DOMAIN)
        self.assertNotEqual(CONFIG_DOMAIN, AUTH_DOMAIN)
        schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        defs = schema["$defs"]
        self.assertEqual(set(defs["typedRange"]["properties"]["type"]["enum"]), NON_RAM_TYPES)
        self.assertEqual(set(defs["gcdRange"]["properties"]["gcd_type"]["enum"]), GCD_TYPES)
        signatures = defs["payload"]["properties"]["acpi"]["properties"]["xsdt_signatures"]
        self.assertEqual((signatures["minItems"], signatures["maxItems"]), (1, XSDT_MAX))
        count = defs["payload"]["properties"]["x2apic_validation"]["properties"]["logical_processor_count"]
        self.assertEqual((count["minimum"], count["maximum"]), (1, LP_MAX_COUNT))
        # Every integer enum is paired with type integer: _validate_types' enum
        # is not type-exact (False == 0).
        for name in ("typedRange", "gcdRange"):
            for field in defs[name]["properties"].values():
                if "enum" in field:
                    self.assertEqual(field["type"], "integer", name)
        self.assertEqual(schema["properties"]["schema_version"], {"const": records.BUNDLE_SCHEMA_VERSION})

    # P23
    def test_no_identifier_fields(self):
        schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        self.assertEqual(identifier_hits(property_names(schema["$defs"])), [])
        document = json.loads(BUNDLE_PATH.read_text(encoding="utf-8"))
        self.assertEqual(identifier_hits(payload_strings(document["payload"])), [])
        # The scan catches what it is for: a payload property such as a serial.
        probe = copy.deepcopy(schema["$defs"])
        probe["pciFunction"]["properties"]["serial_number"] = {"type": "string"}
        self.assertEqual(identifier_hits(property_names(probe)), ["serial_number"])
        self.assertEqual(identifier_hits(payload_strings({"pci": [{"subsystem_id": 1}], "x": "dsn-0"})),
                         ["dsn-0", "subsystem_id"])
        # The envelope's authentication.mac is outside the payload subtree.
        self.assertIn("mac", property_names(schema["properties"]))

    # Q18 and Q21: a real record carries no attestation until C compares every part.
    def test_attestation_scope(self):
        self.assertEqual(ATTESTED_PARTS, set(CONFIG_KEYS) | {"cpu"})
        self.assertEqual(records.C_COMPARED_PARTS, {"acpi", "firmware"})
        attested = host_private()
        attested["x2apic_validation"] = {"validation_id": "lab-x2apic-test-v1", "logical_processor_count": 4,
                                         "configuration_sha256": configuration_digest(attested)}
        with self.assertRaisesRegex(PlatformRecordError, "carries no attestation until"):
            build_signed_record(attested, OTHER_KEY, OTHER_KEY_ID)
        with self.assertRaisesRegex(PlatformRecordError, "carries no attestation until"):
            verify_platform_bundle(mac_bundle(attested, OTHER_KEY, OTHER_KEY_ID), OTHER_KEY, OTHER_KEY_ID)
        validate_platform_payload(attested, check_attestation=False)
        # The scope is the first reason, ahead of a digest mismatch or a
        # named IOMMU table: config-digest gives no digest for such a payload
        # (verification round 2, QF-8).
        stale = copy.deepcopy(attested)
        stale["x2apic_validation"]["configuration_sha256"] = "00" * 32
        stale["acpi"]["xsdt_signatures"].append("IVRS")
        for payload in (attested, stale):
            with self.assertRaises(PlatformRecordError) as caught:
                validate_platform_payload(payload)
            self.assertEqual(str(caught.exception), "x2apic_validation: a host-private record carries no "
                             "attestation until lapisid_vmcb_check_launch compares every part it covers "
                             "(docs/18 section 24, Q18 and Q21)")
        self.assert_accepted(lambda p: None, payload=host_private(), key=OTHER_KEY, key_id=OTHER_KEY_ID)
        with mock.patch.object(records, "C_COMPARED_PARTS", ATTESTED_PARTS - {"cpu"}):
            with self.assertRaisesRegex(PlatformRecordError, "carries no attestation until"):
                build_signed_record(attested, OTHER_KEY, OTHER_KEY_ID)
        with mock.patch.object(records, "C_COMPARED_PARTS", ATTESTED_PARTS):
            bundle = build_signed_record(attested, OTHER_KEY, OTHER_KEY_ID)
            self.assertEqual(verify_platform_bundle(bundle, OTHER_KEY, OTHER_KEY_ID), attested)

    # FW14: the tool's parts are C's, bit for bit, and C_COMPARED_PARTS names
    # exactly the parts in LAPISID_PLATFORM_RECORD_PARTS_C_COMPARED.
    def test_parts_mirror_platform_record_h(self):
        header = (ROOT / "src" / "firmware" / "platform_record" / "platform_record.h").read_text(encoding="utf-8")
        bits = {name.lower(): int(value, 16) for name, value in
                re.findall(r"^#define LAPISID_PLATFORM_RECORD_PART_(\w+) (0x[0-9a-f]+)u$", header, re.M)}
        self.assertEqual(list(bits), [*CONFIG_KEYS, "cpu"])
        self.assertEqual(list(bits.values()), [1 << index for index in range(len(bits))])
        self.assertEqual(set(bits), ATTESTED_PARTS)
        all_parts = re.search(r"^#define LAPISID_PLATFORM_RECORD_PARTS_ALL (0x[0-9a-f]+)u$", header, re.M)
        self.assertEqual(int(all_parts.group(1), 16), sum(bits.values()))
        compared = re.search(r"^#define LAPISID_PLATFORM_RECORD_PARTS_C_COMPARED \\\n((?:.*\\\n)*.*)$", header, re.M)
        expression = compared.group(1)
        named = re.findall(r"LAPISID_PLATFORM_RECORD_PART_(\w+)", expression)
        self.assertEqual(re.sub(r"LAPISID_PLATFORM_RECORD_PART_\w+|[\s()|\\]", "", expression), "")
        self.assertEqual({name.lower() for name in named}, records.C_COMPARED_PARTS)
        self.assertEqual(len(named), len(set(named)))

    def test_fixture_key_id_refused_for_host_private(self):
        payload = host_private()
        with self.assertRaisesRegex(PlatformRecordError, "refused under the fixture key id"):
            build_signed_record(payload, OTHER_KEY, FIXTURE_KEY_ID)
        with self.assertRaisesRegex(PlatformRecordError, "refused under the fixture key id"):
            verify_platform_bundle(mac_bundle(payload, OTHER_KEY, FIXTURE_KEY_ID), OTHER_KEY, FIXTURE_KEY_ID)
        self.assertEqual(FIXTURE_KEY_ID, TEST_KEY_ID)

    # Review QD-3: verify refuses the fixture key id from the bundle's own
    # key_id, also when no key id is expected (verify without --key-id).
    def test_fixture_key_id_refused_without_expected_key_id(self):
        bundle = mac_bundle(host_private(), OTHER_KEY, FIXTURE_KEY_ID)
        with self.assertRaisesRegex(PlatformRecordError, "refused under the fixture key id"):
            verify_platform_bundle(bundle, OTHER_KEY)
        with tempfile.TemporaryDirectory() as folder:
            bundle_path = Path(folder) / "bundle.json"
            key_path = Path(folder) / "key.hex"
            bundle_path.write_text(json_text(bundle), encoding="utf-8")
            key_path.write_text(OTHER_KEY.hex(), encoding="ascii")
            self.assert_cli_refused(run_tool("verify", str(bundle_path), "--key-file", str(key_path)),
                                    "refused under the fixture key id")

    # Review QD-4: the digest pattern the host-private rule relies on, and the
    # inventory's minimum.
    def test_schema_strings_and_minimums(self):
        for digest in ("", "AB" * 32, "ab" * 31, "ab" * 33, "ab" * 31 + "a ", "gg" * 32):
            with self.subTest(firmware_sha256=digest):
                self.assert_refused(lambda p, d=digest: p["firmware"].__setitem__("firmware_sha256", d),
                                    "$.firmware.firmware_sha256: invalid string format", payload=host_private())
        self.assert_accepted(lambda p: p["firmware"].__setitem__("firmware_sha256", "0f" * 32),
                             payload=host_private(), key=OTHER_KEY, key_id=OTHER_KEY_ID)
        self.assert_refused(lambda p: p.update(pci_functions=[], hotplug_ports=[]),
                            "$.pci_functions: invalid array size")

    def test_acpica_signature_list(self):
        self.assertEqual(len(ACPICA_SIGNATURES), 91)
        self.assertEqual(ACPICA_SIGNATURES, ACPICA_A918446F)
        self.assertEqual(len(XSDT_KNOWN_SIGNATURES), 84)
        for signature in ACPICA_SIGNATURES:
            self.assertRegex(signature, r"\A[A-Z0-9_]{3}[A-Z0-9_!]\Z")
        self.assertLessEqual(IOMMU_SIGNATURES | HEADERLESS_SIGNATURES | {"TPM2", "TCPA", "APIC", "FACP",
                                                                         "ASF!", "SSDT", "MCFG", "HPET"},
                             ACPICA_SIGNATURES)
        for absent in ("PCC", "RSDP", "ATKG", "GSCI", "IEIT", "FIDT", "VFCT"):
            self.assertNotIn(absent, ACPICA_SIGNATURES)
        # CDAT comes from a CXL device's DOE mailbox and has no ACPI header
        # (review QT-3).
        self.assertEqual(ACPICA_SIGNATURES - XSDT_KNOWN_SIGNATURES,
                         {"DSDT", "RSDT", "XSDT", "XXXX", "CDAT", "FACS", "S3PT"})

    def test_unknown_signatures(self):
        payload = make_lab_payload()
        payload["acpi"]["xsdt_signatures"] += ["FIDT", "VFCT"]
        reseal(payload)
        validate_platform_payload(payload)
        self.assertEqual(unknown_signatures(payload), ["FIDT", "VFCT"])
        with self.assertRaisesRegex(PlatformRecordError, "XSDT Signature FIDT, VFCT is not one ACPICA"):
            build_signed_record(payload, TEST_KEY, TEST_KEY_ID)
        with self.assertRaisesRegex(PlatformRecordError, "XSDT Signature VFCT is not one ACPICA"):
            build_signed_record(payload, TEST_KEY, TEST_KEY_ID, ["FIDT"])
        bundle = build_signed_record(payload, TEST_KEY, TEST_KEY_ID, ["VFCT", "FIDT", "FIDT"])
        # verify takes the signer's acceptance from the MAC.
        self.assertEqual(verify_platform_bundle(bundle, TEST_KEY, TEST_KEY_ID), payload)
        for superfluous in ("SSDT", "WSMT", "fidt"):
            with self.subTest(superfluous=superfluous):
                with self.assertRaisesRegex(PlatformRecordError, "not an unknown Signature"):
                    build_signed_record(payload, TEST_KEY, TEST_KEY_ID, ["FIDT", "VFCT", superfluous])
        for name in ("DSDT", "RSDT", "XSDT", "XXXX", "CDAT", "ATKG"):
            with self.subTest(name=name):
                odd = reseal(make_lab_payload())
                odd["acpi"]["xsdt_signatures"].append(name)
                reseal(odd)
                self.assertEqual(unknown_signatures(odd), [name])
                with self.assertRaisesRegex(PlatformRecordError, f"XSDT Signature {name} is not one ACPICA"):
                    build_signed_record(odd, TEST_KEY, TEST_KEY_ID)
        with tempfile.TemporaryDirectory() as folder:
            payload_path = Path(folder) / "payload.json"
            output_path = Path(folder) / "record.json"
            payload_path.write_text(json.dumps(payload), encoding="utf-8")
            base = ("sign", str(payload_path), "--key-file", str(KEY_PATH), "--key-id", TEST_KEY_ID,
                    "--output", str(output_path))
            self.assert_cli_refused(run_tool(*base, "--accept-unknown-signature", "FIDT"),
                                    "XSDT Signature VFCT is not one ACPICA")
            self.assertFalse(output_path.exists())
            result = run_tool(*base, "--accept-unknown-signature", "FIDT", "--accept-unknown-signature", "VFCT")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.splitlines(), [
                "[NOTE] signed XSDT Signature 'FIDT', which ACPICA a918446f does not define for an XSDT "
                "entry, because --accept-unknown-signature named it",
                "[NOTE] signed XSDT Signature 'VFCT', which ACPICA a918446f does not define for an XSDT "
                "entry, because --accept-unknown-signature named it",
                "[PASS] signed and verified platform record v1: 8 XSDT Signatures, 4 PCI functions, "
                "x2APIC validation: 4 LPs",
            ])
            result = run_tool("verify", str(output_path), "--key-file", str(KEY_PATH), "--key-id", TEST_KEY_ID)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_verified_payload_is_detached_from_input_document(self):
        document = build_signed_record(make_lab_payload(), TEST_KEY, TEST_KEY_ID)
        payload = verify_platform_bundle(document, TEST_KEY, TEST_KEY_ID)
        self.assertIsNot(payload, document["payload"])
        payload["acpi"]["xsdt_signatures"].append("SSDT")
        self.assertEqual(len(document["payload"]["acpi"]["xsdt_signatures"]), 6)
        bundle = build_signed_record(document["payload"], TEST_KEY, TEST_KEY_ID)
        self.assertIsNot(bundle["payload"], document["payload"])

    def test_cli_bad_input_is_refused_without_traceback(self):
        text = json.dumps(make_lab_payload()).replace('"revision_id": 0', '"revision_id": ' + "9" * 5000, 1)
        self.assertIn("9" * 5000, text)
        with tempfile.TemporaryDirectory() as folder:
            input_path = Path(folder) / "input.json"
            output_path = Path(folder) / "output.json"
            key = ("--key-file", str(KEY_PATH), "--key-id", TEST_KEY_ID)
            cases = {
                "JSON number too long": text,
                "JSON nesting too deep": "[" * 100000 + "]" * 100000,
                "invalid JSON": "{",
                "wrong JSON type": "[]",
            }
            for reason, content in cases.items():
                input_path.write_text(content, encoding="utf-8")
                for command in (("sign", str(input_path), *key, "--output", str(output_path)),
                                ("verify", str(input_path), *key),
                                ("config-digest", str(input_path))):
                    with self.subTest(reason=reason, command=command[0]):
                        self.assert_cli_refused(run_tool(*command), reason)
                        self.assertFalse(output_path.exists())
            self.assert_cli_refused(run_tool("verify", str(Path(folder) / "missing.json"), *key), "missing.json")


if __name__ == "__main__":
    unittest.main()
