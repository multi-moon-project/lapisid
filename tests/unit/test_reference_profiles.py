import copy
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
    _payload_mac,
)

TEST_KEY = bytes(range(32))
TEST_KEY_ID = "lab-reference-signer-v1"
BUNDLE_PATH = ROOT / "tests/fixtures/cpu-reference.lab.json"
KEY_PATH = ROOT / "tests/fixtures/cpu-reference-signing.lab.hex"
TOOL_PATH = ROOT / "tools/lapisid_reference_profiles.py"


class ReferenceProfileTests(unittest.TestCase):
    def assert_payload_invalid(self, change, reason=None):
        payload = copy.deepcopy(make_lab_payload())
        change(payload)
        with self.assertRaises(ReferenceProfileError) as caught:
            build_signed_bundle(payload, TEST_KEY, TEST_KEY_ID)
        if reason:
            self.assertIn(reason, str(caught.exception))

    def test_valid_fixture_and_canonical_signing(self):
        document = json.loads(BUNDLE_PATH.read_text(encoding="utf-8"))
        payload = verify_reference_file(BUNDLE_PATH, TEST_KEY, TEST_KEY_ID)
        self.assertEqual(payload, make_lab_payload())
        self.assertEqual(document, build_signed_bundle(payload, TEST_KEY, TEST_KEY_ID))
        self.assertEqual(len(payload["interface_responses"]), 256)
        self.assertEqual(load_reference_key(KEY_PATH), TEST_KEY)

    def test_reordered_json_has_same_authentication(self):
        payload = make_lab_payload()
        reversed_payload = {
            "interface_responses": payload["interface_responses"],
            "capture": payload["capture"],
            "model": payload["model"],
        }
        self.assertEqual(_payload_mac(payload, TEST_KEY), _payload_mac(reversed_payload, TEST_KEY))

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
        for field, value in (("schema_version", 2), ("payload", [])):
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


if __name__ == "__main__":
    unittest.main()
