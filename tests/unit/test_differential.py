import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from lapisid_diff import EvidenceError, check_pair, check_persistence, negative_controls, read_json, synthetic_case
from lapisid_profiles import load_profile


class DifferentialTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.profile = load_profile(ROOT / "tests/fixtures/lab-profile.json")
        cls.baseline = synthetic_case(cls.profile)
        cls.active = synthetic_case(cls.profile, "active")

    def test_expected_logical_change(self):
        result = check_pair(self.baseline, self.active, self.profile)
        self.assertTrue(any(row.get("transform") == "mac_transform" for row in result))

    def test_negative_controls_detect_every_class(self):
        detected = negative_controls(self.profile)
        self.assertGreaterEqual(len(detected), 10)

    def test_explicit_physical_leak(self):
        bad = copy.deepcopy(self.active)
        for item in bad["observations"]:
            if item["path"] == "nic.permanent":
                item["relation"] = "same_physical"
        with self.assertRaisesRegex(EvidenceError, "physical leak"):
            check_pair(self.baseline, bad, self.profile)

    def test_internal_lab_cert_requires_exact_issuer(self):
        prof = copy.deepcopy(self.profile)
        prof["tpm"]["certificate_policy"] = "internal-lab"
        prof["tpm"]["certificate_issuer"] = "LAB-INTERNAL-CA"
        base = synthetic_case(prof)
        good = synthetic_case(prof, "active")
        physical = copy.deepcopy(good)
        for item in physical["observations"]:
            if item["path"] == "tpm.cert.endorsement":
                item.update(status="observed", value={"issuer": "LAB-PHYSICAL-OEM"})
        with self.assertRaisesRegex(EvidenceError, "issuer"):
            check_pair(base, physical, prof)
        declared = copy.deepcopy(good)
        for item in declared["observations"]:
            if item["path"] == "tpm.cert.endorsement":
                item.update(status="observed", value={"issuer": "LAB-INTERNAL-CA"})
        check_pair(base, declared, prof)

    def test_raw_uuid_and_wmi_must_agree(self):
        bad = copy.deepcopy(self.active)
        for item in bad["observations"]:
            if item["path"] == "raw.smbios.uuid_le":
                item["value"] = item["value"][::-1]
        with self.assertRaisesRegex(EvidenceError, "UUID"):
            check_pair(self.baseline, bad, self.profile)

    def test_unsupported_never_becomes_pass(self):
        bad = copy.deepcopy(self.active)
        for item in bad["observations"]:
            if item["path"].startswith("storage.lab-nvme-boot"):
                item.update(status="unsupported", value=None)
        with self.assertRaisesRegex(EvidenceError, "unsupported"):
            check_pair(self.baseline, bad, self.profile)

    def test_missing_field_fail_closed(self):
        bad = copy.deepcopy(self.active)
        bad["observations"] = [item for item in bad["observations"] if item["path"] != "tpm.cert.endorsement"]
        with self.assertRaisesRegex(EvidenceError, "disposition"):
            check_pair(self.baseline, bad, self.profile)

    def test_private_key_material_in_repo_fixture_not_allowed(self):
        data = json.loads((ROOT / "tests/fixtures/lab-profile.json").read_text(encoding="utf-8"))
        self.assertNotIn("BEGIN PRIVATE KEY", json.dumps(data))
        self.assertNotIn("BEGIN RSA PRIVATE KEY", json.dumps(data))

    def test_duplicate_paths_are_rejected(self):
        bad = copy.deepcopy(self.active)
        bad["observations"].append(copy.deepcopy(bad["observations"][0]))
        with self.assertRaisesRegex(EvidenceError, "duplicate"):
            check_pair(self.baseline, bad, self.profile)

    def test_source_is_required(self):
        bad = copy.deepcopy(self.active)
        bad["observations"][0]["source"] = ""
        with self.assertRaisesRegex(EvidenceError, "source"):
            check_pair(self.baseline, bad, self.profile)

    def test_cli_refuses_fixture_as_real_hardware(self):
        with tempfile.TemporaryDirectory(prefix="lapisid-safe-active-") as folder:
            safe = Path(folder) / "active.json"
            safe.write_text(json.dumps(self.active), encoding="utf-8")
            command = [sys.executable, str(ROOT / "tools/lapisid_diff.py"), "compare",
                       str(ROOT / "tests/fixtures/baseline.example.json"), str(safe),
                       str(ROOT / "tests/fixtures/lab-profile.json")]
            result = subprocess.run(command, text=True, capture_output=True, check=False)
            self.assertEqual(result.returncode, 1)
            self.assertIn("allow-fixtures", result.stderr)
            self.assertNotIn("host-collected", result.stdout)

    def test_cli_detects_deliberate_negative_leak(self):
        command = [sys.executable, str(ROOT / "tools/lapisid_diff.py"), "compare",
                   str(ROOT / "tests/fixtures/baseline.example.json"),
                   str(ROOT / "tests/fixtures/negative-leak.example.json"),
                   str(ROOT / "tests/fixtures/lab-profile.json"), "--allow-fixtures"]
        result = subprocess.run(command, text=True, capture_output=True, check=False)
        self.assertEqual(result.returncode, 1)
        self.assertIn("physical leak", result.stderr)

    def test_persistence_stable_then_detects_drift(self):
        before = synthetic_case(self.profile, "active")
        after = synthetic_case(self.profile, "active")
        rows = check_persistence(before, after, self.profile)
        self.assertTrue(all(row["stable"] == "pass" for row in rows))
        drift = copy.deepcopy(after)
        for item in drift["observations"]:
            if item["path"] == "wmi.system.uuid":
                item["value"] = "10000000-2000-4000-8000-000000000099"
        with self.assertRaisesRegex(EvidenceError, "changed across reboot"):
            check_persistence(before, drift, self.profile)

    def test_functional_fields_must_not_change(self):
        for path in ("storage.geometry", "gpu.pci_functional_ids"):
            bad = copy.deepcopy(self.active)
            for item in bad["observations"]:
                if item["path"] == path:
                    item["value"] = "LAB-ALTERED"
            with self.assertRaisesRegex(EvidenceError, "functional field changed"):
                check_pair(self.baseline, bad, self.profile)


if __name__ == "__main__":
    unittest.main()
