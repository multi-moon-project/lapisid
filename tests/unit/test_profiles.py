import copy
import importlib.util
import json
import subprocess
import tempfile
import unittest
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from lapisid_profiles import read_utf8_json, write_json_lf

if importlib.util.find_spec("cryptography") is not None:
    from lapisid_profiles import ProfileError, load_profile, validate_profile
else:
    load_profile = validate_profile = None
    class ProfileError(ValueError):
        pass


def profile_data():
    return json.loads((ROOT / "tests/fixtures/lab-profile.json").read_text(encoding="utf-8"))


class SharedJsonReaderTests(unittest.TestCase):
    """The one JSON reader used for profiles and evidence (no cryptography needed)."""

    def read(self, data):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "input.json"
            path.write_bytes(data)
            return read_utf8_json(path)

    def test_utf8_bom_is_only_a_signature(self):
        self.assertEqual(self.read(b'\xef\xbb\xbf{"a": [1, "x"]}'), self.read(b'{"a": [1, "x"]}'))

    def test_wide_encodings_refused(self):
        text = '{"a": 1}'
        for data in (text.encode("utf-16"), text.encode("utf-16-le"), text.encode("utf-16-be"),
                     text.encode("utf-32"), text.encode("utf-32-le")):
            with self.assertRaisesRegex(ValueError, "UTF-16/UTF-32 file refused"):
                self.read(data)

    def test_refusals_name_the_file_not_its_folder(self):
        # Review W2 of docs/18 section 26: a [FAIL] line may be pasted into
        # a chat, and the folder can hold the account name.
        cases = (('{"a": 1}'.encode("utf-16"), "input.json: UTF-16/UTF-32 file refused"),
                 (b'{"a": "\xe9"}', "input.json: not valid UTF-8 (byte offset 7)"),
                 (b'{"a": 1, "a": 2}', "input.json: duplicate JSON object key; refusing ambiguous input"),
                 (b'{"a": }', "input.json: invalid JSON (Expecting value, line 1 column 7)"),
                 (b"[" * 100000 + b"]" * 100000, "input.json: JSON nesting too deep; refusing input"),
                 (b"[1" + b"1" * 4300 + b"]", "input.json: JSON number too long; refusing input"))
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "input.json"
            for data, start in cases:
                with self.subTest(start=start):
                    path.write_bytes(data)
                    with self.assertRaises(ValueError) as caught:
                        read_utf8_json(path)
                    self.assertTrue(str(caught.exception).startswith(start), str(caught.exception))
                    self.assertNotIn(Path(folder).name, str(caught.exception))

    def test_invalid_utf8_refused_without_echoing_bytes(self):
        with self.assertRaises(ValueError) as caught:
            self.read('{"a": "caf\u00e9"}'.encode("cp1252"))
        self.assertIn("not valid UTF-8 (byte offset", str(caught.exception))
        self.assertNotIn("0xe9", str(caught.exception))

    def test_duplicate_keys_refused_at_any_depth(self):
        for data in (b'{"a": 1, "a": 2}', b'{"a": {"b": 1, "b": 1}}', b'[{"x": {"y": [{"k": 1, "k": 2}]}}]'):
            with self.assertRaisesRegex(ValueError, "duplicate JSON object key"):
                self.read(data)

    def test_deeply_nested_json_refused_without_recursion_error(self):
        depth = 50000
        data = ('{"schema":' + "[" * depth + "]" * depth + "}").encode("ascii")
        with self.assertRaisesRegex(ValueError, "JSON nesting too deep"):
            self.read(data)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "deep.json"
            path.write_bytes(data)
            command = [sys.executable, str(ROOT / "tools/lapisid_profiles.py"), "validate", str(path)]
            result = subprocess.run(command, text=True, encoding="utf-8", capture_output=True, check=False)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("[FAIL]", result.stderr)
        self.assertIn("nesting too deep", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_invalid_json_reports_position(self):
        with self.assertRaisesRegex(ValueError, "invalid JSON .*line 1"):
            self.read(b'{"a": }')

    def test_overlong_number_refused_in_the_callers_error_class(self):
        # int() converts at most sys.get_int_max_str_digits() digits; the
        # default 4300 is set here so that an environment value of 0 (no
        # limit) cannot hide the case.
        class Refused(ValueError):
            pass

        limit = sys.get_int_max_str_digits()
        sys.set_int_max_str_digits(4300)
        try:
            with self.assertRaisesRegex(ValueError, "JSON number too long; refusing input"):
                self.read(b'{"a": ' + b"9" * 5000 + b"}")
            self.assertEqual(self.read(b"[-1" + b"0" * 4299 + b"]"), [-(10 ** 4299)])
            with tempfile.TemporaryDirectory() as folder:
                path = Path(folder) / "input.json"
                for data, reason in ((b"[1, -" + b"1" * 4301 + b"]", "JSON number too long"),
                                     (b'{"a": {"b": 1, "b": 2}}', "duplicate JSON object key"),
                                     (b'{"a": }', "invalid JSON")):
                    path.write_bytes(data)
                    with self.assertRaisesRegex(Refused, reason):
                        read_utf8_json(path, Refused)
        finally:
            sys.set_int_max_str_digits(limit)

    def test_writer_uses_lf_and_creates_directories(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "a" / "b" / "out.json"
            write_json_lf(path, {"k": ["v", 1]})
            data = path.read_bytes()
        self.assertNotIn(b"\r", data)
        self.assertTrue(data.endswith(b"}\n"))


@unittest.skipUnless(load_profile is not None, "cryptography package needed for synthetic public-key validation")
class ProfileTests(unittest.TestCase):
    def test_valid_fixture(self):
        self.assertEqual(load_profile(ROOT / "tests/fixtures/lab-profile.json")["mode"], "stable")

    def test_duplicate_fallback_key_fails_validate(self):
        text = (ROOT / "tests/fixtures/lab-profile.json").read_bytes().decode("utf-8")
        needle = '"physical_identity_fallback": false,'
        self.assertEqual(text.count(needle), 1)
        doubled = text.replace(needle, '"physical_identity_fallback": true, ' + needle)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "dup-profile.json"
            path.write_bytes(doubled.encode("utf-8"))
            with self.assertRaisesRegex(ProfileError, "duplicate JSON object key"):
                load_profile(path)
            command = [sys.executable, str(ROOT / "tools/lapisid_profiles.py"), "validate", str(path)]
            result = subprocess.run(command, text=True, encoding="utf-8", capture_output=True, check=False)
        self.assertEqual(result.returncode, 2)
        self.assertIn("[FAIL]", result.stderr)
        self.assertNotIn("[PASS]", result.stdout)

    def test_profile_with_utf8_bom_validates(self):
        data = (ROOT / "tests/fixtures/lab-profile.json").read_bytes()
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "bom-profile.json"
            path.write_bytes(b"\xef\xbb\xbf" + data)
            self.assertEqual(load_profile(path), profile_data())
            path.write_bytes(data.decode("utf-8").encode("utf-16"))
            with self.assertRaisesRegex(ProfileError, "UTF-16"):
                load_profile(path)

    def assert_invalid(self, mutate):
        data = copy.deepcopy(profile_data())
        mutate(data)
        with self.assertRaises(ProfileError):
            validate_profile(data)

    def test_storage_must_remain_enabled(self):
        self.assert_invalid(lambda data: data["storage"].update(enabled=False))

    def test_missing_core_property(self):
        self.assert_invalid(lambda data: data["storage"].pop("devices"))

    def test_unknown_field_rejected(self):
        self.assert_invalid(lambda data: data.update(physical_fallback=True, unexpected=1))

    def test_physical_fallback_disabled(self):
        self.assert_invalid(lambda data: data.update(physical_identity_fallback=True))

    def test_specific_profile_reference(self):
        self.assert_invalid(lambda data: data["tpm"].update(identity_profile="another-device-profile"))

    def test_mac_must_be_locally_administered_unicast(self):
        self.assert_invalid(lambda data: data["network"]["adapters"][0].update(logical_mac="03:00:00:00:00:02"))

    def test_mac_globally_administered_unicast_rejected(self):
        # Unicast but NOT locally administered (U/L bit clear): isolates the 'not raw[0] & 2' branch.
        self.assert_invalid(lambda data: data["network"]["adapters"][0].update(logical_mac="00:11:22:33:44:55"))

    def test_mac_syntax(self):
        self.assert_invalid(lambda data: data["network"]["adapters"][0].update(logical_mac="02-00-00-00-00-02"))

    def test_device_binding_cannot_duplicate(self):
        def duplicate(data):
            data["usb"]["devices"][0]["binding_id"] = "lab-nvme-boot"
        self.assert_invalid(duplicate)

    def test_uuid_must_be_v4_canonical_for_synthetic_fixture(self):
        self.assert_invalid(lambda data: data["smbios"].update(uuid="invalid"))

    def test_expected_value_cannot_go_out_of_sync(self):
        self.assert_invalid(lambda data: data["expected_views"].update(**{"storage.serial": "other-value"}))

    def test_public_key_is_actually_parsed(self):
        self.assert_invalid(lambda data: data["tpm"].update(rsa_ek_public_pem="LAB not a real public key"))

    def test_profile_cannot_contain_private_key(self):
        self.assert_invalid(lambda data: data["tpm"].update(rsa_ek_public_pem="-----BEGIN PRIVATE KEY-----\nPRIVATE\n-----END PRIVATE KEY-----"))

    def test_no_host_private_sensitivity_label(self):
        self.assert_invalid(lambda data: data.update(sensitivity="host-private"))

    def test_smbios_uuid_field_order_is_not_bulk_reversal(self):
        from lapisid_profiles import format_smbios_uuid
        original = "00112233-4455-6677-8899-aabbccddeeff"
        self.assertEqual(format_smbios_uuid(original), "33221100554477668899aabbccddeeff")
        raw = bytes.fromhex(format_smbios_uuid(original))
        self.assertEqual(uuid.UUID(bytes_le=raw), uuid.UUID(original))


if __name__ == "__main__":
    unittest.main()
