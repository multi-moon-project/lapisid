import copy
import hashlib
import hmac
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from lapisid_reference_profiles import (
    ReferenceProfileError, build_signed_bundle, load_reference_key,
    make_lab_payload, verify_reference_bundle, verify_reference_file,
    _canonical_payload, _payload_mac,
)

TEST_KEY = bytes(range(32))
TEST_KEY_ID = "lab-reference-signer-v1"
BUNDLE_PATH = ROOT / "tests/fixtures/cpu-reference.lab.json"
KEY_PATH = ROOT / "tests/fixtures/cpu-reference-signing.lab.hex"
TOOL_PATH = ROOT / "tools/lapisid_reference_profiles.py"
# The format v1 domain, kept here only to build v1 bundles for the tests.
V1_AUTH_DOMAIN = b"LAPISID-CPU-REFERENCE-V1\x00"
V1_REFUSED = "schema_version 1 bundle refused"


def v1_bundle(key):
    """A bundle as format v1 signed it: no topology, the v1 domain."""
    payload = make_lab_payload()
    del payload["topology"]
    mac = hmac.new(key, V1_AUTH_DOMAIN + _canonical_payload(payload), hashlib.sha256).hexdigest()
    return {"schema_version": 1, "payload": payload,
            "authentication": {"algorithm": "HMAC-SHA256", "key_id": TEST_KEY_ID, "mac": mac}}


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
            with self.assertRaisesRegex(ReferenceProfileError, "32 bytes"):
                load_reference_key(Path(folder) / "missing.hex")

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
            result = subprocess.run(command, text=True, encoding="utf-8", capture_output=True, check=False)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("[PASS]", result.stdout)
            result = subprocess.run(command, text=True, encoding="utf-8", capture_output=True, check=False)
            self.assertEqual(result.returncode, 2)
            self.assertIn("[FAIL]", result.stderr)
            verify = subprocess.run(
                [sys.executable, "-I", str(TOOL_PATH), "verify", str(BUNDLE_PATH),
                 "--key-file", str(KEY_PATH), "--key-id", TEST_KEY_ID],
                text=True, encoding="utf-8", capture_output=True, check=False)
            self.assertEqual(verify.returncode, 0, verify.stderr)
            self.assertIn("256 interface leaves", verify.stdout)
            self.assertNotIn("GenuineIntel", verify.stdout + verify.stderr)

    def test_cli_bad_input_does_not_claim_pass(self):
        with tempfile.TemporaryDirectory() as folder:
            bad_path = Path(folder) / "bad.json"
            bad_path.write_text('{"payload": []}', encoding="utf-8")
            result = subprocess.run(
                [sys.executable, "-I", str(TOOL_PATH), "verify", str(bad_path), "--key-file", str(KEY_PATH)],
                text=True, encoding="utf-8", capture_output=True, check=False)
            self.assertEqual(result.returncode, 2)
            self.assertIn("[FAIL]", result.stderr)
            self.assertNotIn("[PASS]", result.stdout)
            self.assertNotIn("Traceback", result.stderr)

    def test_cli_refuses_v1_bundle_and_v1_payload(self):
        with tempfile.TemporaryDirectory() as folder:
            bundle_path = Path(folder) / "v1-bundle.json"
            bundle_path.write_text(json.dumps(v1_bundle(TEST_KEY)), encoding="utf-8")
            result = subprocess.run(
                [sys.executable, "-I", str(TOOL_PATH), "verify", str(bundle_path),
                 "--key-file", str(KEY_PATH), "--key-id", TEST_KEY_ID],
                text=True, encoding="utf-8", capture_output=True, check=False)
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
                text=True, encoding="utf-8", capture_output=True, check=False)
            self.assertEqual(result.returncode, 2)
            self.assertIn("required property 'topology' missing", result.stderr)
            self.assertFalse(output_path.exists())
            self.assertNotIn("Traceback", result.stderr)


if __name__ == "__main__":
    unittest.main()
