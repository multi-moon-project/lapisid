import contextlib
import copy
import errno
import hashlib
import hmac
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import lapisid_files as files
import lapisid_reference_profiles as reference
from lapisid_reference_profiles import (
    ReferenceProfileError, build_signed_bundle, load_reference_key,
    make_lab_payload, migrate_v1_bundle, verify_reference_bundle,
    verify_reference_file, _canonical_payload, _payload_mac,
)

TEST_KEY = bytes(range(32))
TEST_KEY_ID = "lab-reference-signer-v1"
BUNDLE_PATH = ROOT / "tests/fixtures/cpu-reference.lab.json"
KEY_PATH = ROOT / "tests/fixtures/cpu-reference-signing.lab.hex"
TOOL_PATH = ROOT / "tools/lapisid_reference_profiles.py"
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
# The format v1 domain, kept here only to build v1 bundles for the tests.
V1_AUTH_DOMAIN = b"LAPISID-CPU-REFERENCE-V1\x00"
V1_REFUSED = "schema_version 1 bundle refused"


def v1_bundle(key, payload=None):
    """A bundle as format v1 signed it: no topology, the v1 domain. The
    payload defaults to the lab payload without its topology."""
    if payload is None:
        payload = make_lab_payload()
        del payload["topology"]
    mac = hmac.new(key, V1_AUTH_DOMAIN + _canonical_payload(payload), hashlib.sha256).hexdigest()
    return {"schema_version": 1, "payload": payload,
            "authentication": {"algorithm": "HMAC-SHA256", "key_id": TEST_KEY_ID, "mac": mac}}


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


def run_main(*arguments):
    """main() in this process, for cases that patch a module: (code, stdout, stderr).
    main turns Ctrl+C into a [FAIL] line (re-review RW-1); one that escapes
    fails the test here, instead of stopping the whole test run."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = reference.main(list(arguments))
        except KeyboardInterrupt:
            raise AssertionError("KeyboardInterrupt escaped main()") from None
    return code, out.getvalue(), err.getvalue()


def make_svm_payload(count=16, threads=16, apic_id_size=4, other_ecx_bits=0):
    """Synthetic AMD reference in the gate fixture's shape (test_native.c
    svm_test_packages): Fn0000_0001 states the package as Table E-5 does,
    HTT set and LogicalProcessorCount = threads for two or more threads, HTT
    clear for one. Not a hardware capture."""
    payload = make_lab_payload()
    payload["model"].update(profile_id="lab-reference-svm-test", vendor_id=b"AuthenticAMD".hex(),
                            signature=0x00A20F12, backend="svm")
    payload["capture"]["leaf0"] = {"eax": 0x10, "ebx": 0x68747541, "ecx": 0x444D4163, "edx": 0x69746E65}
    if threads > 1:
        ebx, edx = ((threads & 0xFF) << 16) | 0x800, 0x178BFBFF
    else:
        ebx, edx = 0x00100800, 0x078BFBFF
    payload["capture"]["leaf1"] = {"eax": 0x00A20F12, "ebx": ebx, "ecx": 0x7EF8320B, "edx": edx}
    payload["topology"] = {
        "logical_processor_count": count,
        "address_leaf_ecx": (apic_id_size << 12) | ((threads - 1) & 0xFF) | other_ecx_bits,
    }
    return payload


class ReferenceProfileTests(unittest.TestCase):
    def assert_payload_invalid(self, change, reason=None):
        payload = copy.deepcopy(make_lab_payload())
        change(payload)
        with self.assertRaises(ReferenceProfileError) as caught:
            build_signed_bundle(payload, TEST_KEY, TEST_KEY_ID)
        if reason:
            self.assertIn(reason, str(caught.exception))

    def assert_svm_invalid(self, payload, reason):
        with self.assertRaises(ReferenceProfileError) as caught:
            build_signed_bundle(payload, TEST_KEY, TEST_KEY_ID)
        self.assertIn(reason, str(caught.exception))

    def assert_svm_valid(self, payload):
        bundle = build_signed_bundle(payload, TEST_KEY, TEST_KEY_ID)
        self.assertEqual(verify_reference_bundle(bundle, TEST_KEY, TEST_KEY_ID), payload)

    def test_valid_fixture_and_canonical_signing(self):
        document = json.loads(BUNDLE_PATH.read_text(encoding="utf-8"))
        payload = verify_reference_file(BUNDLE_PATH, TEST_KEY, TEST_KEY_ID)
        self.assertEqual(payload, make_lab_payload())
        self.assertEqual(document, build_signed_bundle(payload, TEST_KEY, TEST_KEY_ID))
        self.assertEqual(document["schema_version"], 2)
        self.assertEqual(payload["topology"], {"logical_processor_count": 4, "address_leaf_ecx": 0})
        self.assertEqual(len(payload["interface_responses"]), 256)
        self.assertEqual(load_reference_key(KEY_PATH), TEST_KEY)

    def test_reordered_json_has_same_authentication(self):
        payload = make_lab_payload()
        reversed_payload = {
            "topology": payload["topology"],
            "interface_responses": payload["interface_responses"],
            "capture": payload["capture"],
            "model": payload["model"],
        }
        self.assertEqual(_payload_mac(payload, TEST_KEY), _payload_mac(reversed_payload, TEST_KEY))

    def test_v1_bundles_are_refused_without_downgrade(self):
        # A genuine v1 bundle, and a v2 bundle relabelled as v1.
        with self.assertRaisesRegex(ReferenceProfileError, V1_REFUSED):
            verify_reference_bundle(v1_bundle(TEST_KEY), TEST_KEY, TEST_KEY_ID)
        document = build_signed_bundle(make_lab_payload(), TEST_KEY, TEST_KEY_ID)
        document["schema_version"] = 1
        with self.assertRaisesRegex(ReferenceProfileError, V1_REFUSED):
            verify_reference_bundle(document, TEST_KEY, TEST_KEY_ID)
        # A v1 payload relabelled as v2 lacks the topology, with any MAC.
        document = v1_bundle(TEST_KEY)
        document["schema_version"] = 2
        with self.assertRaisesRegex(ReferenceProfileError, "required property 'topology' missing"):
            verify_reference_bundle(document, TEST_KEY, TEST_KEY_ID)
        document["authentication"]["mac"] = _payload_mac(document["payload"], TEST_KEY)
        with self.assertRaisesRegex(ReferenceProfileError, "required property 'topology' missing"):
            verify_reference_bundle(document, TEST_KEY, TEST_KEY_ID)
        # A complete v2 payload with a MAC over the v1 domain.
        document = build_signed_bundle(make_lab_payload(), TEST_KEY, TEST_KEY_ID)
        document["authentication"]["mac"] = hmac.new(
            TEST_KEY, V1_AUTH_DOMAIN + _canonical_payload(document["payload"]), hashlib.sha256).hexdigest()
        with self.assertRaisesRegex(ReferenceProfileError, "authentication failed"):
            verify_reference_bundle(document, TEST_KEY, TEST_KEY_ID)
        # A payload without a topology cannot be signed.
        payload = make_lab_payload()
        del payload["topology"]
        with self.assertRaisesRegex(ReferenceProfileError, "required property 'topology' missing"):
            build_signed_bundle(payload, TEST_KEY, TEST_KEY_ID)
        # Only the integer 1 names v1; other values fail the schema.
        for version in (True, 1.0, "1", 0, 3):
            document = build_signed_bundle(make_lab_payload(), TEST_KEY, TEST_KEY_ID)
            document["schema_version"] = version
            with self.assertRaises(ReferenceProfileError) as caught:
                verify_reference_bundle(document, TEST_KEY, TEST_KEY_ID)
            self.assertNotIn(V1_REFUSED, str(caught.exception))
            self.assertIn("schema_version", str(caught.exception))

    def test_migrate_v1_verifies_the_v1_mac_then_signs_v2(self):
        topology = {"logical_processor_count": 4, "address_leaf_ecx": 0}
        document = v1_bundle(TEST_KEY)
        before = copy.deepcopy(document)
        migrated = migrate_v1_bundle(document, TEST_KEY, TEST_KEY_ID, topology)
        self.assertEqual(document, before)
        expected = copy.deepcopy(before["payload"])
        expected["topology"] = dict(topology)
        self.assertEqual(verify_reference_bundle(migrated, TEST_KEY, TEST_KEY_ID), expected)
        # The lab payload migrates to exactly the committed v2 fixture.
        self.assertEqual(migrated, json.loads(BUNDLE_PATH.read_text(encoding="utf-8")))
        # The result holds copies: changing the inputs afterwards changes nothing.
        topology["logical_processor_count"] = 8
        document["payload"]["model"]["microcode_revision"] = 0x23
        self.assertEqual(verify_reference_bundle(migrated, TEST_KEY, TEST_KEY_ID), expected)
        # An SVM reference migrates under the SVM topology rules.
        payload = make_svm_payload()
        svm_topology = payload.pop("topology")
        migrated = migrate_v1_bundle(v1_bundle(TEST_KEY, payload), TEST_KEY, TEST_KEY_ID, svm_topology)
        self.assertEqual(verify_reference_bundle(migrated, TEST_KEY, TEST_KEY_ID)["topology"], svm_topology)
        with self.assertRaisesRegex(ReferenceProfileError, "whole packages"):
            migrate_v1_bundle(v1_bundle(TEST_KEY, payload), TEST_KEY, TEST_KEY_ID,
                              dict(svm_topology, logical_processor_count=24))
        with self.assertRaisesRegex(ReferenceProfileError, "NC \\+ 1 must equal"):
            migrate_v1_bundle(v1_bundle(TEST_KEY, payload), TEST_KEY, TEST_KEY_ID,
                              dict(svm_topology, address_leaf_ecx=0x400E))

    def test_migrate_v1_refuses_what_it_cannot_authenticate(self):
        topology = {"logical_processor_count": 4, "address_leaf_ecx": 0}

        def refused(document, reason, key=TEST_KEY, key_id=TEST_KEY_ID, given=topology):
            with self.assertRaisesRegex(ReferenceProfileError, reason):
                migrate_v1_bundle(document, key, key_id, given)

        def changed(change):
            document = v1_bundle(TEST_KEY)
            change(document)
            return document

        not_v1 = "migrate-v1 needs a schema_version 1 bundle"
        malformed = "v1 bundle authentication block is malformed"
        failed = "v1 bundle authentication failed"
        # Changed payload or MAC, the wrong key, a MAC over the v2 domain.
        refused(changed(lambda d: d["payload"]["interface_responses"][0]["result"].update(eax=1)), failed)
        refused(changed(lambda d: d["payload"]["model"].update(microcode_revision=0x23)), failed)
        refused(changed(lambda d: d["authentication"].update(mac="00" * 32)), failed)
        refused(v1_bundle(TEST_KEY), failed, key=bytes(reversed(TEST_KEY)))
        refused(changed(lambda d: d["authentication"].update(mac=_payload_mac(d["payload"], TEST_KEY))), failed)
        # Another signer, named by the bundle or by the caller.
        refused(v1_bundle(TEST_KEY), "provisioned signer", key_id="another-signer")
        refused(changed(lambda d: d["authentication"].update(key_id="another-signer")), "provisioned signer")
        # Only an integer 1, with exactly the v1 envelope.
        refused(build_signed_bundle(make_lab_payload(), TEST_KEY, TEST_KEY_ID), not_v1)
        for version in (True, 1.0, "1", 0, 2, None):
            refused(changed(lambda d, version=version: d.update(schema_version=version)), not_v1)
        refused(changed(lambda d: d.update(extra=1)), not_v1)
        refused(changed(lambda d: d.pop("authentication")), not_v1)
        for document in ([], "v1", None):
            refused(document, not_v1)
        # The authentication block: fixed fields, algorithm and MAC form.
        refused(changed(lambda d: d["authentication"].update(algorithm="none")), malformed)
        refused(changed(lambda d: d["authentication"].update(extra=1)), malformed)
        refused(changed(lambda d: d["authentication"].pop("algorithm")), malformed)
        refused(changed(lambda d: d["authentication"].update(key_id=1)), malformed)
        refused(changed(lambda d: d.update(authentication=[])), malformed)
        for mac in (None, "0" * 63, "0" * 65, "g" * 64, "é" * 64):
            refused(changed(lambda d, mac=mac: d["authentication"].update(mac=mac)), malformed)
        refused(changed(lambda d: d["authentication"].update(mac=d["authentication"]["mac"].upper())), malformed)
        # A payload that already has a topology, with a valid v1 MAC, or none.
        refused(v1_bundle(TEST_KEY, make_lab_payload()), "object without topology")
        refused(changed(lambda d: d.update(payload=[])), "object without topology")
        # Nesting the encoder cannot follow is refused before any MAC check.
        deep = []
        for _ in range(200000):
            deep = [deep]
        refused(changed(lambda d: d["payload"].update(model=deep)), "cannot be canonicalized")
        # Authenticated, then refused by the v2 rules: the topology, and a v1
        # payload that the v2 validation does not accept either.
        for given, reason in (({"logical_processor_count": 0, "address_leaf_ecx": 0}, "expected 1..4096"),
                              ({"logical_processor_count": 4}, "'address_leaf_ecx' missing"),
                              (dict(topology, apic_id_size=4), "unknown property 'apic_id_size'"),
                              ([4, 0], "\\$.topology: wrong JSON type")):
            refused(v1_bundle(TEST_KEY), reason, given=given)
        payload = make_lab_payload()
        del payload["topology"]
        payload["capture"]["leaf1"]["ecx"] = 0x80000000
        refused(v1_bundle(TEST_KEY, payload), "hypervisor-present")

    def test_topology_count_is_1_to_4096(self):
        for count in (0, -1, 4097, 2**32):
            self.assert_payload_invalid(
                lambda data, count=count: data["topology"].update(logical_processor_count=count),
                "topology.logical_processor_count: expected 1..4096")
        for count in (True, "4", 4.0, None):
            self.assert_payload_invalid(
                lambda data, count=count: data["topology"].update(logical_processor_count=count),
                "$.topology.logical_processor_count: wrong JSON type")
        for count in (1, 4096):
            payload = make_lab_payload()
            payload["topology"]["logical_processor_count"] = count
            self.assertEqual(build_signed_bundle(payload, TEST_KEY, TEST_KEY_ID)["payload"], payload)

    def test_topology_ecx_is_u32_and_not_interpreted_for_vmx(self):
        for ecx in (-1, 0x100000000):
            self.assert_payload_invalid(
                lambda data, ecx=ecx: data["topology"].update(address_leaf_ecx=ecx),
                "topology.address_leaf_ecx: expected one uint32 value")
        self.assert_payload_invalid(
            lambda data: data["topology"].update(address_leaf_ecx=False),
            "$.topology.address_leaf_ecx: wrong JSON type")
        # VMX: any uint32, whatever leaf 1 says.
        for ecx in (0xFFFFFFFF, 0x400E, 0x300F):
            payload = make_lab_payload()
            payload["topology"].update(logical_processor_count=3, address_leaf_ecx=ecx)
            self.assertEqual(build_signed_bundle(payload, TEST_KEY, TEST_KEY_ID)["payload"], payload)

    def test_topology_fields_are_fixed(self):
        self.assert_payload_invalid(lambda data: data.pop("topology"), "required property 'topology' missing")
        self.assert_payload_invalid(
            lambda data: data["topology"].pop("logical_processor_count"),
            "required property 'logical_processor_count' missing")
        self.assert_payload_invalid(
            lambda data: data["topology"].pop("address_leaf_ecx"),
            "required property 'address_leaf_ecx' missing")
        self.assert_payload_invalid(
            lambda data: data["topology"].update(apic_id_size=4), "unknown property 'apic_id_size'")
        self.assert_payload_invalid(lambda data: data.update(topology=[4, 0]), "$.topology: wrong JSON type")

    def test_topology_is_authenticated(self):
        for field, value in (("logical_processor_count", 5), ("address_leaf_ecx", 1)):
            document = build_signed_bundle(make_lab_payload(), TEST_KEY, TEST_KEY_ID)
            document["payload"]["topology"][field] = value
            with self.assertRaisesRegex(ReferenceProfileError, "authentication failed"):
                verify_reference_bundle(document, TEST_KEY, TEST_KEY_ID)

    def test_svm_topology_the_gate_can_accept(self):
        # The lab model's shape, two packages, 144-thread packages with
        # ApicIdSize 8 (NC above 7Fh), one LP per package, and Fn8000_0008_ECX
        # bits outside NC and ApicIdSize, which the tool does not interpret.
        self.assert_svm_valid(make_svm_payload())
        self.assert_svm_valid(make_svm_payload(count=32))
        self.assert_svm_valid(make_svm_payload(count=144, threads=144, apic_id_size=8))
        self.assert_svm_valid(make_svm_payload(count=4, threads=1, apic_id_size=0))
        self.assert_svm_valid(make_svm_payload(other_ecx_bits=0xFFFC0F00 | 0x00030000))
        self.assert_svm_valid(make_svm_payload(count=4096, threads=128, apic_id_size=7))

    def test_svm_topology_the_gate_can_never_accept_is_refused(self):
        # HTT set: NC + 1 must equal LogicalProcessorCount, and NC is at
        # least 1. Leaf 1 here states sixteen threads.
        payload = make_svm_payload()
        payload["topology"]["address_leaf_ecx"] = 0x400E
        self.assert_svm_invalid(payload, "NC + 1 must equal")
        payload["topology"]["address_leaf_ecx"] = 0x4010
        self.assert_svm_invalid(payload, "NC + 1 must equal")
        payload = make_svm_payload()
        payload["capture"]["leaf1"]["ebx"] = 0x00010800
        payload["topology"].update(logical_processor_count=4, address_leaf_ecx=0x0000)
        self.assert_svm_invalid(payload, "NC must be at least 1")
        # A 256-thread package: LogicalProcessorCount has eight bits.
        self.assert_svm_invalid(make_svm_payload(count=256, threads=256, apic_id_size=8), "NC + 1 must equal")
        # HTT clear: NC is 0.
        payload = make_svm_payload(count=4, threads=1, apic_id_size=1)
        payload["topology"]["address_leaf_ecx"] = 0x1001
        self.assert_svm_invalid(payload, "HTT clear in capture.leaf1, NC must be 0")
        # ApicIdSize too small for sixteen threads, ApicIdSize 0 included.
        self.assert_svm_invalid(make_svm_payload(apic_id_size=3), "ApicIdSize too small")
        self.assert_svm_invalid(make_svm_payload(apic_id_size=0), "ApicIdSize too small")
        self.assert_svm_invalid(make_svm_payload(count=9, threads=9, apic_id_size=3), "ApicIdSize too small")
        self.assert_svm_valid(make_svm_payload(count=9, threads=9, apic_id_size=4))
        # Not whole packages: 24 or 8 LPs of sixteen-thread packages.
        self.assert_svm_invalid(make_svm_payload(count=24), "whole packages")
        self.assert_svm_invalid(make_svm_payload(count=8), "whole packages")
        # The same topology is not interpreted for VMX.
        payload = make_svm_payload(count=24)
        payload["model"]["backend"] = "vmx"
        self.assertEqual(build_signed_bundle(payload, TEST_KEY, TEST_KEY_ID)["payload"], payload)

    def test_svm_topology_reads_only_its_bit_fields(self):
        # ApicIdSize is Fn8000_0008_ECX[15:12] and nothing above it: bits from
        # 16 up do not make an ApicIdSize of 3 hold sixteen threads.
        self.assert_svm_invalid(make_svm_payload(apic_id_size=3, other_ecx_bits=0x00010000),
                                "ApicIdSize too small")
        self.assert_svm_invalid(make_svm_payload(apic_id_size=3, other_ecx_bits=0xFFFF0000),
                                "ApicIdSize too small")
        # LogicalProcessorCount is Fn0000_0001_EBX[23:16]; the initial APIC ID
        # in bits 31:24 is not part of it.
        for apic_id in (0x05000000, 0xFF000000):
            payload = make_svm_payload()
            payload["capture"]["leaf1"]["ebx"] |= apic_id
            self.assert_svm_valid(payload)

    def test_mutated_payload_and_wrong_key_fail_authentication(self):
        document = build_signed_bundle(make_lab_payload(), TEST_KEY, TEST_KEY_ID)
        document["payload"]["interface_responses"][0]["result"]["eax"] ^= 1
        with self.assertRaisesRegex(ReferenceProfileError, "authentication failed"):
            verify_reference_bundle(document, TEST_KEY, TEST_KEY_ID)
        with self.assertRaisesRegex(ReferenceProfileError, "authentication failed"):
            verify_reference_bundle(build_signed_bundle(make_lab_payload(), TEST_KEY, TEST_KEY_ID),
                                    bytes(reversed(TEST_KEY)), TEST_KEY_ID)

    def test_mutated_mac_and_wrong_signer_id_fail(self):
        document = build_signed_bundle(make_lab_payload(), TEST_KEY, TEST_KEY_ID)
        document["authentication"]["mac"] = "00" * 32
        with self.assertRaisesRegex(ReferenceProfileError, "authentication failed"):
            verify_reference_bundle(document, TEST_KEY, TEST_KEY_ID)
        with self.assertRaisesRegex(ReferenceProfileError, "signer"):
            verify_reference_bundle(build_signed_bundle(make_lab_payload(), TEST_KEY, TEST_KEY_ID),
                                    TEST_KEY, "another-signer")

    def test_signature_must_match_capture_and_be_nonzero(self):
        self.assert_payload_invalid(lambda data: data["model"].update(signature=0), "signature")
        self.assert_payload_invalid(
            lambda data: data["capture"]["leaf1"].update(eax=data["model"]["signature"] ^ 1), "signature")

    def test_vendor_must_match_exact_register_bytes(self):
        self.assert_payload_invalid(
            lambda data: data["model"].update(vendor_id="00" + data["model"]["vendor_id"][2:]), "vendor_id")
        self.assert_payload_invalid(
            lambda data: data["model"].update(vendor_id="00" * 12), "vendor_id")
        self.assert_payload_invalid(
            lambda data: data["capture"]["leaf0"].update(ebx=data["capture"]["leaf0"]["ebx"] ^ 1), "vendor_id")

    def test_leaf_zero_must_advertise_leaf_one(self):
        self.assert_payload_invalid(lambda data: data["capture"]["leaf0"].update(eax=0), "leaf0.eax")

    def test_virtualized_capture_cannot_be_called_native(self):
        self.assert_payload_invalid(
            lambda data: data["capture"]["leaf1"].update(ecx=0x80000000), "hypervisor-present")

    def test_securely_signed_virtualized_capture_is_still_rejected(self):
        document = build_signed_bundle(make_lab_payload(), TEST_KEY, TEST_KEY_ID)
        document["payload"]["capture"]["leaf1"]["ecx"] = 0x80000000
        document["authentication"]["mac"] = _payload_mac(document["payload"], TEST_KEY)
        with self.assertRaisesRegex(ReferenceProfileError, "hypervisor-present"):
            verify_reference_bundle(document, TEST_KEY, TEST_KEY_ID)

    def test_interface_table_must_have_exactly_256_ordered_entries(self):
        self.assert_payload_invalid(lambda data: data["interface_responses"].pop(), "array size")
        self.assert_payload_invalid(
            lambda data: data["interface_responses"].append(copy.deepcopy(data["interface_responses"][-1])),
            "array size")

    def test_duplicate_and_shifted_leaves_are_rejected(self):
        def duplicate(data):
            data["interface_responses"][5] = copy.deepcopy(data["interface_responses"][4])
        self.assert_payload_invalid(duplicate, "exactly once in order")
        self.assert_payload_invalid(
            lambda data: data["interface_responses"].reverse(), "exactly once in order")

    def test_model_and_capture_registers_require_u32(self):
        self.assert_payload_invalid(lambda data: data["model"].update(signature=-1), "model.signature")
        self.assert_payload_invalid(
            lambda data: data["model"].update(microcode_revision=0x100000000), "microcode_revision")
        self.assert_payload_invalid(
            lambda data: data["capture"]["leaf0"].update(edx=0x100000000), "capture.leaf0")
        self.assert_payload_invalid(
            lambda data: data["capture"]["leaf0"].update(edx=-1), "capture.leaf0")

    def test_interface_boundaries_and_nonzero_subleaf(self):
        self.assert_payload_invalid(
            lambda data: data["interface_responses"][0].update(leaf=0x40000100), "exactly once")
        self.assert_payload_invalid(
            lambda data: data["interface_responses"][255].update(leaf=0x40000000), "exactly once")
        self.assert_payload_invalid(
            lambda data: data["interface_responses"][1].update(subleaf=1), "constant")

    def test_register_range_and_unknown_fields_are_rejected(self):
        self.assert_payload_invalid(
            lambda data: data["interface_responses"][5]["result"].update(eax=0x100000000), "uint32")
        self.assert_payload_invalid(
            lambda data: data["interface_responses"][0]["result"].update(eax=True), "wrong JSON type")
        self.assert_payload_invalid(
            lambda data: data["interface_responses"][0].update(unexpected=1), "unexpected")
        self.assert_payload_invalid(lambda data: data.update(extra=1), "extra")

    def test_envelope_format_and_auth_algorithm_are_fixed(self):
        document = build_signed_bundle(make_lab_payload(), TEST_KEY, TEST_KEY_ID)
        for field, value in (("schema_version", 3), ("payload", [])):
            modified = copy.deepcopy(document)
            modified[field] = value
            with self.assertRaises(ReferenceProfileError):
                verify_reference_bundle(modified, TEST_KEY, TEST_KEY_ID)
        modified = copy.deepcopy(document)
        modified["authentication"]["algorithm"] = "none"
        with self.assertRaises(ReferenceProfileError):
            verify_reference_bundle(modified, TEST_KEY, TEST_KEY_ID)

    def test_backend_enum_is_fixed(self):
        self.assert_payload_invalid(lambda data: data["model"].update(backend="kvm"), "not permitted")
        alternate = make_lab_payload()
        alternate["model"]["backend"] = "svm"
        self.assertEqual(build_signed_bundle(alternate, TEST_KEY, TEST_KEY_ID)["payload"], alternate)

    def test_bad_model_or_firmware_metadata(self):
        self.assert_payload_invalid(lambda data: data["model"].update(profile_id="REAL HOST"), "invalid string format")
        self.assert_payload_invalid(lambda data: data["model"].update(firmware_sha256="bad"), "firmware_sha256")

    def test_host_private_reference_requires_firmware_digest(self):
        payload = make_lab_payload()
        payload["model"]["sensitivity"] = "host-private"
        with self.assertRaisesRegex(ReferenceProfileError, "firmware digest"):
            build_signed_bundle(payload, TEST_KEY, TEST_KEY_ID)
        payload["model"]["firmware_sha256"] = "11" * 32
        self.assertEqual(build_signed_bundle(payload, TEST_KEY, TEST_KEY_ID)["payload"], payload)

    def test_key_file_requires_exactly_32_bytes_of_hex(self):
        with tempfile.TemporaryDirectory() as folder:
            key_path = Path(folder) / "key.hex"
            for text in ("00", "zz" * 32, "11" * 31, "00" * 33):
                key_path.write_text(text, encoding="ascii")
                with self.assertRaisesRegex(ReferenceProfileError, "32 bytes"):
                    load_reference_key(key_path)
            # A file that cannot be read is reported as such (review QT-8
            # of the platform tool, docs/18 section 26), by the reason
            # alone: no path, which can carry the account name.
            for unreadable in (Path(folder) / "missing.hex", Path(folder)):
                with self.subTest(unreadable=unreadable.name):
                    with self.assertRaises(ReferenceProfileError) as caught:
                        load_reference_key(unreadable)
                    self.assertRegex(str(caught.exception),
                                     r"\Acannot read the reference key file \([A-Za-z ]+\)\Z")
                    # The same through the CLI; the folder's own name finds
                    # a path in any form (review T6).
                    result = subprocess.run(
                        [sys.executable, "-I", str(TOOL_PATH), "verify", str(BUNDLE_PATH),
                         "--key-file", str(unreadable), "--key-id", TEST_KEY_ID],
                        text=True, encoding="utf-8", capture_output=True,
                        stdin=subprocess.DEVNULL, timeout=120, check=False)
                    self.assertEqual(result.returncode, 2)
                    self.assertRegex(result.stderr, r"\A\[FAIL\] cannot read the reference key file "
                                                    r"\([A-Za-z ]+\)\n\Z")
                    self.assertNotIn(Path(folder).name, result.stdout + result.stderr)
            secret = TEST_KEY.hex().encode("ascii")
            # A byte order mark (Windows PowerShell 5.1 -Encoding utf8) and
            # whitespace around the digits are accepted, in that order only.
            for data in (secret, secret.upper(), b"\xef\xbb\xbf" + secret, b"\xef\xbb\xbf\r\n" + secret + b"\r\n",
                         b"\xef\xbb\xbf " + secret, b" \t" + secret + b"\n"):
                with self.subTest(accepted=data[:6]):
                    key_path.write_bytes(data)
                    self.assertEqual(load_reference_key(key_path), TEST_KEY)
            for data in (b" \xef\xbb\xbf" + secret, b"\xef\xbb\xbf\xef\xbb\xbf" + secret, secret + b"0",
                         secret[:-1] + b"g", "\u00e9".encode("utf-8") + secret):
                with self.subTest(refused=data[:6]):
                    key_path.write_bytes(data)
                    with self.assertRaises(ReferenceProfileError) as caught:
                        load_reference_key(key_path)
                    self.assertEqual(str(caught.exception), "reference key file must contain exactly 32 bytes as hex")

    def test_verified_payload_is_detached_from_input_document(self):
        document = build_signed_bundle(make_lab_payload(), TEST_KEY, TEST_KEY_ID)
        document["authentication"]["mac"] = _payload_mac(document["payload"], TEST_KEY)
        payload = verify_reference_bundle(document, TEST_KEY, TEST_KEY_ID)
        self.assertIsNot(payload, document["payload"])
        payload["model"]["backend"] = "svm"
        self.assertEqual(document["payload"]["model"]["backend"], "vmx")

    def test_cli_sign_verify_and_refusal_to_overwrite(self):
        with tempfile.TemporaryDirectory() as folder:
            payload_path = Path(folder) / "payload.json"
            output_path = Path(folder) / "bundle.json"
            payload_path.write_text(json.dumps(make_lab_payload()), encoding="utf-8")
            command = [sys.executable, "-I", str(TOOL_PATH), "sign", str(payload_path),
                       "--key-file", str(KEY_PATH), "--key-id", TEST_KEY_ID, "--output", str(output_path)]
            result = subprocess.run(command, text=True, encoding="utf-8", capture_output=True,
                                    stdin=subprocess.DEVNULL, timeout=120, check=False)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("[PASS]", result.stdout)
            result = subprocess.run(command, text=True, encoding="utf-8", capture_output=True,
                                    stdin=subprocess.DEVNULL, timeout=120, check=False)
            self.assertEqual(result.returncode, 2)
            self.assertIn("[FAIL]", result.stderr)
            verify = subprocess.run(
                [sys.executable, "-I", str(TOOL_PATH), "verify", str(BUNDLE_PATH),
                 "--key-file", str(KEY_PATH), "--key-id", TEST_KEY_ID],
                text=True, encoding="utf-8", capture_output=True, stdin=subprocess.DEVNULL, timeout=120, check=False)
            self.assertEqual(verify.returncode, 0, verify.stderr)
            self.assertIn("256 interface leaves", verify.stdout)
            self.assertNotIn("GenuineIntel", verify.stdout + verify.stderr)

    def test_cli_bad_input_does_not_claim_pass(self):
        with tempfile.TemporaryDirectory() as folder:
            bad_path = Path(folder) / "bad.json"
            bad_path.write_text('{"payload": []}', encoding="utf-8")
            result = subprocess.run(
                [sys.executable, "-I", str(TOOL_PATH), "verify", str(bad_path), "--key-file", str(KEY_PATH)],
                text=True, encoding="utf-8", capture_output=True, stdin=subprocess.DEVNULL, timeout=120, check=False)
            self.assertEqual(result.returncode, 2)
            self.assertIn("[FAIL]", result.stderr)
            self.assertNotIn("[PASS]", result.stdout)
            self.assertNotIn("Traceback", result.stderr)
            # A missing input is named by its file name alone: the folder
            # can hold the account name (review W2).
            for command in (["verify", str(Path(folder) / "missing.json"), "--key-file", str(KEY_PATH),
                             "--key-id", TEST_KEY_ID],
                            ["sign", str(Path(folder) / "missing.json"), "--key-file", str(KEY_PATH),
                             "--key-id", TEST_KEY_ID, "--output", str(Path(folder) / "out.json")]):
                with self.subTest(command=command[0]):
                    result = subprocess.run([sys.executable, "-I", str(TOOL_PATH), *command], text=True,
                                            encoding="utf-8", capture_output=True,
                                            stdin=subprocess.DEVNULL, timeout=120, check=False)
                    self.assertEqual(result.returncode, 2)
                    self.assertEqual(result.stderr, "[FAIL] [Errno 2] No such file or directory: 'missing.json'\n")
                    self.assertNotIn(Path(folder).name, result.stdout + result.stderr)
            self.assertEqual(sorted(os.listdir(folder)), ["bad.json"])

    def test_cli_refuses_v1_bundle_and_v1_payload(self):
        with tempfile.TemporaryDirectory() as folder:
            bundle_path = Path(folder) / "v1-bundle.json"
            bundle_path.write_text(json.dumps(v1_bundle(TEST_KEY)), encoding="utf-8")
            result = subprocess.run(
                [sys.executable, "-I", str(TOOL_PATH), "verify", str(bundle_path),
                 "--key-file", str(KEY_PATH), "--key-id", TEST_KEY_ID],
                text=True, encoding="utf-8", capture_output=True, stdin=subprocess.DEVNULL, timeout=120, check=False)
            self.assertEqual(result.returncode, 2)
            self.assertIn(V1_REFUSED, result.stderr)
            self.assertNotIn("[PASS]", result.stdout)
            self.assertNotIn("Traceback", result.stderr)
            payload = make_lab_payload()
            del payload["topology"]
            payload_path = Path(folder) / "v1-payload.json"
            output_path = Path(folder) / "bundle.json"
            payload_path.write_text(json.dumps(payload), encoding="utf-8")
            result = subprocess.run(
                [sys.executable, "-I", str(TOOL_PATH), "sign", str(payload_path), "--key-file", str(KEY_PATH),
                 "--key-id", TEST_KEY_ID, "--output", str(output_path)],
                text=True, encoding="utf-8", capture_output=True, stdin=subprocess.DEVNULL, timeout=120, check=False)
            self.assertEqual(result.returncode, 2)
            self.assertIn("required property 'topology' missing", result.stderr)
            self.assertFalse(output_path.exists())
            self.assertNotIn("Traceback", result.stderr)

    def assert_cli_refused(self, result, reason):
        self.assertEqual(result.returncode, 2, result.stdout)
        self.assertIn(reason, result.stderr)
        self.assertNotIn("[PASS]", result.stdout)
        self.assertNotIn("Traceback", result.stderr)

    def test_cli_migrate_v1_writes_a_new_verified_v2_bundle(self):
        with tempfile.TemporaryDirectory() as folder:
            v1_path = Path(folder) / "v1-bundle.json"
            v2_path = Path(folder) / "v2-bundle.json"
            v1_text = json.dumps(v1_bundle(TEST_KEY), indent=2)
            v1_path.write_text(v1_text, encoding="utf-8")
            migrate = ["migrate-v1", str(v1_path), "--key-file", str(KEY_PATH), "--key-id", TEST_KEY_ID,
                       "--logical-processor-count", "4", "--address-leaf-ecx", "0x0"]
            result = run_tool(*migrate, "--output", str(v2_path))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("[PASS] migrated CPU reference v1 to v2", result.stdout)
            self.assertEqual(v1_path.read_text(encoding="utf-8"), v1_text)
            v2_text = v2_path.read_text(encoding="utf-8")
            self.assertEqual(v2_text, BUNDLE_PATH.read_text(encoding="utf-8"))
            result = run_tool("verify", str(v2_path), "--key-file", str(KEY_PATH), "--key-id", TEST_KEY_ID)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("[PASS] authenticated CPU reference v2", result.stdout)
            # Never replaced: neither the v2 bundle, nor the v1 bundle as output.
            for output in (v2_path, v1_path):
                result = run_tool(*migrate, "--output", str(output))
                self.assert_cli_refused(result, "[FAIL]")
            self.assertEqual(v2_path.read_text(encoding="utf-8"), v2_text)
            self.assertEqual(v1_path.read_text(encoding="utf-8"), v1_text)

    def test_cli_migrate_v1_refusals_write_nothing(self):
        with tempfile.TemporaryDirectory() as folder:
            output_path = Path(folder) / "v2-bundle.json"
            tampered = v1_bundle(TEST_KEY)
            tampered["payload"]["model"]["microcode_revision"] = 0x23
            cases = (
                (tampered, "4", "0", TEST_KEY_ID, "v1 bundle authentication failed"),
                (v1_bundle(TEST_KEY), "4", "0", "another-signer", "provisioned signer"),
                (build_signed_bundle(make_lab_payload(), TEST_KEY, TEST_KEY_ID), "4", "0", TEST_KEY_ID,
                 "migrate-v1 needs a schema_version 1 bundle"),
                (v1_bundle(TEST_KEY), "0", "0", TEST_KEY_ID, "expected 1..4096"),
                (v1_bundle(TEST_KEY), "4", "-1", TEST_KEY_ID, "expected one uint32 value"),
                (v1_bundle(TEST_KEY), "4", "0x100000000", TEST_KEY_ID, "expected one uint32 value"),
                (v1_bundle(TEST_KEY), "4", "zz", TEST_KEY_ID, "invalid"),
                (v1_bundle(TEST_KEY), "four", "0", TEST_KEY_ID, "invalid int value"),
            )
            for index, (document, count, ecx, key_id, reason) in enumerate(cases):
                input_path = Path(folder) / f"input-{index}.json"
                input_path.write_text(json.dumps(document), encoding="utf-8")
                result = run_tool("migrate-v1", str(input_path), "--key-file", str(KEY_PATH), "--key-id", key_id,
                                  "--logical-processor-count", count, f"--address-leaf-ecx={ecx}",
                                  "--output", str(output_path))
                with self.subTest(case=index):
                    self.assert_cli_refused(result, reason)
                    self.assertFalse(output_path.exists())

    # The bundle goes through lapisid_files.write_new_file (docs/18 section
    # 26): complete or not at all, never over an existing file without
    # --force, and the [FAIL] line names a leftover. migrate-v1 has no
    # --force, so its refusal names none.
    def test_cli_sign_writes_complete_or_nothing(self):
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            payload_path = folder / "payload.json"
            output_path = folder / "out" / "bundle.json"
            payload_path.write_text(json.dumps(make_lab_payload()), encoding="utf-8")
            sign = ("sign", str(payload_path), "--key-file", str(KEY_PATH), "--key-id", TEST_KEY_ID,
                    "--output", str(output_path))

            def fail_fsync(descriptor):
                raise OSError(28, "No space left on device (simulated)")
            with mock.patch.object(files.os, "fsync", fail_fsync):
                self.assertEqual(run_main(*sign), (2, "", "[FAIL] [Errno 28] No space left on device (simulated)\n"))
            self.assertEqual(os.listdir(output_path.parent), [])
            self.assertEqual(run_main(*sign)[0], 0)
            written = output_path.read_bytes()
            self.assertEqual(reference.verify_reference_file(output_path, TEST_KEY, TEST_KEY_ID),
                             make_lab_payload())
            self.assertEqual(written, reference.json_text(build_signed_bundle(make_lab_payload(), TEST_KEY,
                                                                             TEST_KEY_ID)).encode("utf-8"))
            self.assertNotIn(b"\r", written)
            output_path.write_text("old bundle", encoding="utf-8")
            self.assertEqual(run_main(*sign), (2, "", "[FAIL] bundle.json already exists; nothing was replaced "
                                                      "(--force replaces it)\n"))
            self.assertEqual(output_path.read_text(encoding="utf-8"), "old bundle")
            with mock.patch.object(files, "discard", lambda path: False):
                code, out, err = run_main(*sign)
            leftovers = [name for name in os.listdir(output_path.parent) if name != "bundle.json"]
            self.assertEqual(len(leftovers), 1)
            self.assertRegex(leftovers[0], r"\A\.lapisid-[0-9a-f]{32}\.tmp\Z")
            self.assertEqual((code, err), (2, "[FAIL] bundle.json already exists; nothing was replaced (--force "
                                              f"replaces it); the temporary file {leftovers[0]} could not be "
                                              "removed; delete it\n"))
            (output_path.parent / leftovers[0]).unlink()
            with mock.patch.object(files.os, "fsync", fail_fsync):
                self.assertEqual(run_main(*sign, "--force")[0], 2)
            self.assertEqual(output_path.read_text(encoding="utf-8"), "old bundle")
            self.assertEqual(os.listdir(output_path.parent), ["bundle.json"])
            self.assertEqual(run_main(*sign, "--force")[0], 0)
            self.assertEqual(output_path.read_bytes(), written)
            self.assertEqual(os.listdir(output_path.parent), ["bundle.json"])
            (folder / "taken").mkdir()
            refusals = [(".", "--output must name a file"), ("..", "--output must name a file"),
                        (str(folder / "taken"), "taken is a folder; --output must name a file")]
            # A trailing separator or '.' names a folder, not a file: pathlib
            # would drop it and write the file newdir (re-review RW-4).
            for output in (str(folder / "newdir") + os.sep, os.path.join(folder, "newdir", "."),
                           os.path.join(folder, "x", ".", "y", "."),
                           *((str(folder / "newdir") + os.altsep,) if os.altsep else ())):
                refusals.append((output, "--output must name a file"))
            for output, reason in refusals:
                for force in ((), ("--force",)):
                    with self.subTest(output=output, force=force):
                        self.assertEqual(run_main(*sign[:-1], output, *force), (2, "", f"[FAIL] {reason}\n"))
            v1_path = folder / "v1.json"
            v1_path.write_text(json.dumps(v1_bundle(TEST_KEY)), encoding="utf-8")
            migrate = ("migrate-v1", str(v1_path), "--key-file", str(KEY_PATH), "--key-id", TEST_KEY_ID,
                       "--logical-processor-count", "4", "--address-leaf-ecx", "0x0", "--output", str(output_path))
            self.assertEqual(run_main(*migrate), (2, "", "[FAIL] bundle.json already exists; nothing was replaced\n"))
            self.assertEqual(output_path.read_bytes(), written)
            self.assertEqual(sorted(os.listdir(folder)), ["out", "payload.json", "taken", "v1.json"])

    # Ctrl+C ends in one [FAIL] line that names any leftover by its file
    # name, not in a traceback that names folders (re-review RW-1).
    def test_cli_interrupt_is_one_fail_line(self):
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            payload_path = folder / "payload.json"
            output_path = folder / "out" / "bundle.json"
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
            leftovers = [name for name in os.listdir(output_path.parent) if name != "bundle.json"]
            self.assertEqual(len(leftovers), 1)
            self.assertRegex(leftovers[0], r"\A\.lapisid-[0-9a-f]{32}\.tmp\Z")
            self.assertEqual((code, out, err), (2, "", "[FAIL] interrupted; --output is only ever written complete; "
                                                       f"the temporary file {leftovers[0]} could not be removed; "
                                                       "delete it\n"))
            self.assertEqual(len(pauses), files.FILE_RETRIES)  # one in the swap, the rest in the removal
            self.assertEqual(output_path.read_text(encoding="utf-8"), "old bundle")
            (output_path.parent / leftovers[0]).unlink()
            # migrate-v1 writes --output too; verify writes nothing.
            v1_path = folder / "v1.json"
            v1_path.write_text(json.dumps(v1_bundle(TEST_KEY)), encoding="utf-8")
            migrate = ("migrate-v1", str(v1_path), "--key-file", str(KEY_PATH), "--key-id", TEST_KEY_ID,
                       "--logical-processor-count", "4", "--address-leaf-ecx", "0x0",
                       "--output", str(folder / "v2.json"))
            with mock.patch.object(files.os, "fsync", mock.Mock(side_effect=KeyboardInterrupt)):
                self.assertEqual(run_main(*migrate),
                                 (2, "", "[FAIL] interrupted; --output is only ever written complete\n"))
            with mock.patch.object(reference, "verify_reference_file", mock.Mock(side_effect=KeyboardInterrupt)):
                self.assertEqual(run_main("verify", str(BUNDLE_PATH), "--key-file", str(KEY_PATH),
                                          "--key-id", TEST_KEY_ID), (2, "", "[FAIL] interrupted\n"))
            self.assertEqual(sorted(os.listdir(folder)), ["out", "payload.json", "v1.json"])
            self.assertEqual(os.listdir(output_path.parent), ["bundle.json"])

    def test_cli_interrupt_names_every_leftover(self):
        # Final review FC-2: a Ctrl+C during a later cleanup carries its own
        # leftover's note; the failure it replaced, with the note of a
        # partial file under the final name (the POSIX fallback), is its
        # context. The line names both, and does not claim that --output is
        # only ever written complete.
        temp_note = "the temporary file .lapisid-0.tmp could not be removed; delete it"
        partial_note = "the partial file bundle.json could not be removed; delete it"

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
            with mock.patch.object(reference, "write_new_file", interrupted):
                self.assertEqual(run_main("sign", str(payload_path), "--key-file", str(KEY_PATH), "--key-id",
                                          TEST_KEY_ID, "--output", str(Path(folder) / "bundle.json")),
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
                    "--output", str(Path(folder) / "bundle.json"))
            noted = ("--noted-failure", "write_new_file")
            result = run_probe("none", *sign, options=noted)
            self.assertEqual((result.returncode, result.stdout, result.stderr),
                             (2, "", f"[FAIL] {failed}; {note}\n"))
            result = run_probe("call:fail_line", *sign, options=noted)
            self.assertEqual((result.returncode, result.stdout, result.stderr),
                             (2, "", f"[FAIL] interrupted; {note}\n"))
            self.assertEqual(os.listdir(folder), ["payload.json"])

    def test_cli_migrate_v1_hidden_error_shows_none_of_the_input(self):
        # Fix review FX-C-1: migrate-v1 hides the encoder's error ('raise
        # ... from None'); the encoder's notes name the payload's keys, so
        # they stay hidden from the [FAIL] line as well.
        def refused(payload):
            error = RecursionError("maximum recursion depth exceeded (simulated)")
            error.add_note("when serializing dict item 'k9298'")
            raise error
        with tempfile.TemporaryDirectory() as folder:
            v1_path = Path(folder) / "v1.json"
            v1_path.write_text(json.dumps(v1_bundle(TEST_KEY)), encoding="utf-8")
            migrate = ("migrate-v1", str(v1_path), "--key-file", str(KEY_PATH), "--key-id", TEST_KEY_ID,
                       "--logical-processor-count", "4", "--address-leaf-ecx", "0x0",
                       "--output", str(Path(folder) / "v2.json"))
            with mock.patch.object(reference, "_canonical_payload", refused):
                self.assertEqual(run_main(*migrate),
                                 (2, "", "[FAIL] v1 bundle payload cannot be canonicalized\n"))
            self.assertEqual(os.listdir(folder), ["v1.json"])

    # Final review FC-1: a Ctrl+C outside main's try, while the tool loads
    # or parses its arguments or once it printed its last line, ends in one
    # [FAIL] line and exit 2 (the tool's _interrupted hook, WR22), not in a
    # traceback whose frames name the folders of the tool and of Python.
    # Any other uncaught error still ends in a traceback.
    def test_cli_interrupt_outside_main_is_one_fail_line(self):
        verify = ("verify", str(BUNDLE_PATH), "--key-file", str(KEY_PATH))
        passed = ("[PASS] authenticated CPU reference v2: 256 interface leaves, LP topology, "
                  "model binding and native-capture gate\n")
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

    def test_cli_interrupt_in_main_after_a_stdout_line(self):
        # Writer review FY-C-1: main's own handler prints its [FAIL] line
        # through lapisid_files.print_fail. A Ctrl+C once migrate-v1 printed
        # its [PASS] line, inside main's try, ends in exit 2 with the [FAIL]
        # line after the [PASS] line on one pipe, and with exit 2, not
        # Python's "Exception ignored while flushing" and 120, when the
        # reader of stdout is gone.
        writing = "[FAIL] interrupted; --output is only ever written complete\n"
        with tempfile.TemporaryDirectory() as folder:
            v1_path = Path(folder) / "v1-bundle.json"
            v1_path.write_text(json.dumps(v1_bundle(TEST_KEY), indent=2), encoding="utf-8")
            migrate = ("migrate-v1", str(v1_path), "--key-file", str(KEY_PATH), "--key-id", TEST_KEY_ID,
                       "--logical-processor-count", "4", "--address-leaf-ecx", "0x0", "--output")
            passed = run_tool(*migrate, str(Path(folder) / "v2-a.json"))
            self.assertEqual(passed.returncode, 0, passed.stderr)
            merged = run_probe("creturn:main.print", *migrate, str(Path(folder) / "v2-b.json"), merged=True)
            read_end, write_end = os.pipe()
            os.close(read_end)
            try:
                gone = run_probe("creturn:main.print", *migrate, str(Path(folder) / "v2-c.json"),
                                 stdout=write_end)
            finally:
                os.close(write_end)
        self.assertEqual((merged.returncode, merged.stdout), (2, passed.stdout + writing))
        self.assertEqual((gone.returncode, gone.stderr), (2, writing))

    def test_cli_force_help_says_the_bundle_is_replaced(self):
        # Re-review RW-8: --force replaces the file; it is not written
        # through. Whitespace is dropped because argparse wraps the help.
        result = run_tool("sign", "--help")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("".join(("replace the output bundle with a new file; a symbolic or hard link to it is "
                               "replaced, not written through; on POSIX the new file takes the old mode and a "
                               "read-only bundle is replaced too (Windows refuses it)").split()),
                      "".join(result.stdout.split()))

    def test_cli_overlong_number_is_refused_without_traceback(self):
        # More digits than int() converts by default (4300); -I keeps any
        # environment setting of the limit away from the tool.
        text = json.dumps(make_lab_payload()).replace(
            '"logical_processor_count": 4', '"logical_processor_count": ' + "9" * 5000, 1)
        self.assertIn("9" * 5000, text)
        with tempfile.TemporaryDirectory() as folder:
            input_path = Path(folder) / "input.json"
            output_path = Path(folder) / "output.json"
            input_path.write_text(text, encoding="utf-8")
            key = ("--key-file", str(KEY_PATH), "--key-id", TEST_KEY_ID)
            for command in (("sign", str(input_path), *key, "--output", str(output_path)),
                            ("verify", str(input_path), *key),
                            ("migrate-v1", str(input_path), *key, "--logical-processor-count", "4",
                             "--address-leaf-ecx", "0", "--output", str(output_path))):
                with self.subTest(command=command[0]):
                    self.assert_cli_refused(run_tool(*command), "JSON number too long")
                    self.assertFalse(output_path.exists())


if __name__ == "__main__":
    unittest.main()
