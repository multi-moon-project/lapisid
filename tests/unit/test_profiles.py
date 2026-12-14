import copy
import importlib.util
import json
import unittest
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

if importlib.util.find_spec("cryptography") is not None:
    from lapisid_profiles import ProfileError, load_profile, validate_profile
else:
    load_profile = validate_profile = None
    class ProfileError(ValueError):
        pass


def profile_data():
    return json.loads((ROOT / "tests/fixtures/lab-profile.json").read_text(encoding="utf-8"))


@unittest.skipUnless(load_profile is not None, "cryptography package needed for synthetic public-key validation")
class ProfileTests(unittest.TestCase):
    def test_valid_fixture(self):
        self.assertEqual(load_profile(ROOT / "tests/fixtures/lab-profile.json")["mode"], "stable")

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
