import base64
import contextlib
import copy
import io
import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import lapisid_diff
from lapisid_diff import (EvidenceError, check_pair, check_persistence, ek_public_spki_sha256,
                          evidence_kind, is_empty_evidence, mac_normalize, negative_controls,
                          negative_leak_case, parse_collected_at, read_json, rsa_public_blob_b64,
                          synthetic_case, synthetic_ek_values, validate_index)
from lapisid_profiles import device_instance_marker, json_text, load_profile, validate_profile

DIFF = ROOT / "tools/lapisid_diff.py"
PROFILE = ROOT / "tests/fixtures/lab-profile.json"
BASELINE_FIXTURE = ROOT / "tests/fixtures/baseline.example.json"
LEAK_FIXTURE = ROOT / "tests/fixtures/negative-leak.example.json"


def run_cli(*args, env=None):
    command = [sys.executable, str(DIFF), *[str(arg) for arg in args]]
    return subprocess.run(command, text=True, encoding="utf-8", capture_output=True, check=False, env=env)


def write_evidence(folder, name, payload):
    path = Path(folder) / name
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def set_value(evidence, path, **fields):
    for item in evidence["observations"]:
        if item["path"] == path:
            item.update(fields)
            return evidence
    raise AssertionError(f"{path} not in synthetic case")


def host_labelled(evidence):
    """Synthetic data carrying the host envelope labels; sources stay 'synthetic-fixture'."""
    labelled = copy.deepcopy(evidence)
    labelled.update(sensitivity="host-private", platform="windows-x64", collection_complete=True,
                    elevated=False, collector={"name": "lapisid-read-only-baseline", "version": "0.2.0"})
    return labelled


class DifferentialTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.profile = load_profile(PROFILE)
        cls.baseline = synthetic_case(cls.profile)
        cls.active = synthetic_case(cls.profile, "active")

    def test_expected_logical_change(self):
        result = check_pair(self.baseline, self.active, self.profile)
        self.assertTrue(any(row.get("transform") == "mac_transform" for row in result))

    def test_negative_controls_detect_every_class(self):
        detected = negative_controls(self.profile)
        self.assertEqual(len(detected), 11)
        self.assertIn("explicit-ek-leak", detected)
        self.assertIn("ek-not-a-key", detected)

    def test_explicit_physical_leak(self):
        bad = set_value(copy.deepcopy(self.active), "nic.permanent", relation="same_physical")
        with self.assertRaisesRegex(EvidenceError, "physical leak"):
            check_pair(self.baseline, bad, self.profile)

    def test_internal_lab_cert_requires_exact_issuer(self):
        prof = copy.deepcopy(self.profile)
        prof["tpm"]["certificate_policy"] = "internal-lab"
        prof["tpm"]["certificate_issuer"] = "LAB-INTERNAL-CA"
        base = synthetic_case(prof)
        good = synthetic_case(prof, "active")
        physical = set_value(copy.deepcopy(good), "tpm.cert.endorsement",
                             status="observed", value={"issuer": "LAB-PHYSICAL-OEM"})
        with self.assertRaisesRegex(EvidenceError, "issuer"):
            check_pair(base, physical, prof)
        declared = set_value(copy.deepcopy(good), "tpm.cert.endorsement",
                             status="observed", value={"issuer": "LAB-INTERNAL-CA"})
        check_pair(base, declared, prof)

    def test_cert_not_observed_is_not_called_a_leak(self):
        for status in ("unsupported", "unavailable", "error"):
            bad = set_value(copy.deepcopy(self.active), "tpm.cert.endorsement", status=status, value=None)
            with self.assertRaisesRegex(EvidenceError, f"{status}; certificate absence not proven"):
                check_pair(self.baseline, bad, self.profile)
        leak = set_value(copy.deepcopy(self.active), "tpm.cert.endorsement",
                         status="observed", value={"issuer": "LAB-PHYSICAL-OEM"})
        with self.assertRaisesRegex(EvidenceError, "physical certificate leak"):
            check_pair(self.baseline, leak, self.profile)

    def test_raw_uuid_and_wmi_must_agree(self):
        bad = copy.deepcopy(self.active)
        for item in bad["observations"]:
            if item["path"] == "raw.smbios.uuid_le":
                item["value"] = item["value"][::-1]
        with self.assertRaisesRegex(EvidenceError, "UUID"):
            check_pair(self.baseline, bad, self.profile)

    def test_unsupported_never_becomes_pass(self):
        bad = set_value(copy.deepcopy(self.active), "storage.lab-nvme-boot.serial", status="unsupported", value=None)
        with self.assertRaisesRegex(EvidenceError, "unsupported"):
            check_pair(self.baseline, bad, self.profile)

    def test_missing_field_fail_closed(self):
        bad = copy.deepcopy(self.active)
        bad["observations"] = [item for item in bad["observations"] if item["path"] != "tpm.cert.endorsement"]
        with self.assertRaisesRegex(EvidenceError, "disposition"):
            check_pair(self.baseline, bad, self.profile)

    def test_private_key_material_in_repo_fixture_not_allowed(self):
        data = json.loads(PROFILE.read_text(encoding="utf-8"))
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
            safe = write_evidence(folder, "active.json", self.active)
            result = run_cli("compare", BASELINE_FIXTURE, safe, PROFILE)
            self.assertEqual(result.returncode, 1)
            self.assertIn("allow-fixtures", result.stderr)
            self.assertNotIn("host-collected", result.stdout)

    def test_cli_detects_deliberate_negative_leak(self):
        result = run_cli("compare", BASELINE_FIXTURE, LEAK_FIXTURE, PROFILE, "--allow-fixtures")
        self.assertEqual(result.returncode, 1)
        self.assertIn("physical leak", result.stderr)

    def test_cli_compare_fixtures_reported_as_synthetic_only(self):
        with tempfile.TemporaryDirectory() as folder:
            active = write_evidence(folder, "active.json", self.active)
            result = run_cli("compare", BASELINE_FIXTURE, active, PROFILE, "--allow-fixtures")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["evidence_kind"], "synthetic-only")

    def test_persistence_stable_then_detects_drift(self):
        before = synthetic_case(self.profile, "active")
        after = copy.deepcopy(before)
        after.update(case_id="synthetic-active-after-reboot", collected_at="2026-01-01T00:05:00.1234567Z")
        rows = check_persistence(before, after, self.profile)
        self.assertTrue(all(row["stable"] == "pass" for row in rows))
        self.assertIn({"path": "storage.lab-raid-array.serial", "stable": "pass"}, rows)
        drift = set_value(copy.deepcopy(after), "wmi.system.uuid", value="10000000-2000-4000-8000-000000000099")
        with self.assertRaisesRegex(EvidenceError, "changed across reboot"):
            check_persistence(before, drift, self.profile)

    def test_persistence_refuses_same_collection(self):
        before = synthetic_case(self.profile, "active")
        with self.assertRaisesRegex(EvidenceError, "case_id is identical"):
            check_persistence(before, copy.deepcopy(before), self.profile)
        for stamp in ("2026-01-01T00:00:00Z", "2025-12-31T23:59:59.9999999Z"):
            after = copy.deepcopy(before)
            after.update(case_id="other-case", collected_at=stamp)
            with self.assertRaisesRegex(EvidenceError, "strictly later"):
                check_persistence(before, after, self.profile)

    def test_cli_persistence_refuses_same_file_twice(self):
        with tempfile.TemporaryDirectory() as folder:
            active = write_evidence(folder, "active.json", self.active)
            result = run_cli("persistence", active, active, PROFILE, "--allow-fixtures")
        self.assertEqual(result.returncode, 1)
        self.assertIn("distinct collections", result.stderr)
        self.assertNotIn("pass_scoped", result.stdout)

    def test_cli_refusal_names_the_input_by_role_and_file_only(self):
        # Re-review RW-8: the two inputs of compare and persistence can have
        # one file name in two folders; a refusal says which input failed,
        # by its role, and names the file, never its folder. The profile and
        # the fixture's output too (final review FC-3).
        with tempfile.TemporaryDirectory() as folder:
            first, second = Path(folder) / "first", Path(folder) / "second"
            first.mkdir()
            second.mkdir()
            good = write_evidence(first, "baseline.json", self.baseline)
            bad = second / "baseline.json"
            bad.write_text("{", encoding="utf-8")
            missing = second / "missing.json"
            listed = second / "list.json"
            listed.write_text("[1]", encoding="utf-8")
            invalid = "baseline.json: invalid JSON ("
            absent = "[Errno 2] No such file or directory: 'missing.json'"
            cases = ((("compare", bad, good, PROFILE, "--allow-fixtures"), "baseline: " + invalid),
                     (("compare", good, bad, PROFILE, "--allow-fixtures"), "active: " + invalid),
                     (("persistence", bad, good, PROFILE, "--allow-fixtures"), "before: " + invalid),
                     (("persistence", good, bad, PROFILE, "--allow-fixtures"), "after: " + invalid),
                     (("compare", good, missing, PROFILE, "--allow-fixtures"), "active: " + absent),
                     (("persistence", missing, good, PROFILE, "--allow-fixtures"), "before: " + absent),
                     (("summary", missing), "baseline: " + absent),
                     (("baseline", bad), "baseline: " + invalid),
                     (("compare", good, good, missing, "--allow-fixtures"), "profile: " + absent),
                     (("persistence", good, good, listed, "--allow-fixtures"),
                      "profile: list.json: profile must be a JSON object"),
                     (("self-test", missing), "profile: " + absent),
                     (("fixture", missing, first / "fixture.json"), "profile: " + absent),
                     (("fixture", PROFILE, second), "output: [Errno "))
            for arguments, reason in cases:
                with self.subTest(command=arguments[0], reason=reason):
                    result = run_cli(*arguments)
                    self.assertEqual(result.returncode, 1, result.stderr)
                    self.assertNotIn("Traceback", result.stderr)
                    self.assertTrue(json.loads(result.stderr)["reason"].startswith(reason), result.stderr)
                    self.assertNotIn(Path(folder).name, result.stderr)

    def test_collected_at_parsing(self):
        key = lambda text: parse_collected_at({"collected_at": text})
        self.assertLess(key("2026-12-14T05:00:00.1234567Z"), key("2026-12-14T05:00:00.1234568Z"))
        self.assertLess(key("2026-12-14T05:00:00.4999999Z"), key("2026-12-14T05:00:00.5Z"))
        self.assertLess(key("2026-12-14T05:00:00Z"), key("2026-12-14T05:00:00.0000001Z"))
        self.assertEqual(key("2026-12-14T05:00:00.5Z"), key("2026-12-14T05:00:00.5000000Z"))
        for bad in ("2026-12-14T05:00:00+07:00", "2026-12-14 05:00:00Z", "2026-12-14T05:00:00.12345678Z",
                    "2026-13-01T00:00:00Z", "", None):
            with self.assertRaises(EvidenceError):
                key(bad)

    def test_functional_fields_must_not_change(self):
        for path in ("storage.geometry", "gpu.pci_functional_ids"):
            bad = set_value(copy.deepcopy(self.active), path, value="LAB-ALTERED")
            with self.assertRaisesRegex(EvidenceError, "functional field changed"):
                check_pair(self.baseline, bad, self.profile)


class EvidenceIndexTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.profile = load_profile(PROFILE)
        cls.active = synthetic_case(cls.profile, "active")

    def mutated(self, **fields):
        return set_value(copy.deepcopy(self.active), "usb.serial", **fields)

    def test_status_vocabulary(self):
        for status in ("observed", "unavailable", "unsupported", "error", "absent"):
            value = "LAB-VALUE" if status == "observed" else None
            validate_index(self.mutated(status=status, value=value))
        for status in ("Observed", "ok", "", None):
            with self.assertRaisesRegex(EvidenceError, "status must be one of"):
                validate_index(self.mutated(status=status))

    def test_empty_evidence_mirrors_collector(self):
        for empty in (None, "", "   \t", {}, [], {"a": "", "b": None}, ["", [None, {"c": " "}]]):
            self.assertTrue(is_empty_evidence(empty), empty)
            with self.assertRaisesRegex(EvidenceError, "observed value missing or empty"):
                validate_index(self.mutated(value=empty))
        for real in (0, False, 0.0, "x", {"a": 0}, [False], ["", "x"]):
            self.assertFalse(is_empty_evidence(real), real)
            validate_index(self.mutated(value=real))

    def test_non_observed_rows_carry_null(self):
        with self.assertRaisesRegex(EvidenceError, "unsupported observation must have value null"):
            validate_index(self.mutated(status="unsupported", value="LAB-VALUE"))
        with self.assertRaisesRegex(EvidenceError, "must have value null"):
            validate_index(self.mutated(status="error", value=0))

    def test_paths_unique_case_insensitively(self):
        bad = copy.deepcopy(self.active)
        twin = copy.deepcopy(bad["observations"][0])
        twin["path"] = twin["path"].upper()
        bad["observations"].append(twin)
        with self.assertRaisesRegex(EvidenceError, "case-insensitive"):
            validate_index(bad)

    def test_sensitivity_must_be_known(self):
        for label in (None, "synthetic", "SYNTHETIC-PUBLIC", "host", ""):
            bad = copy.deepcopy(self.active)
            if label is None:
                bad.pop("sensitivity")
            else:
                bad["sensitivity"] = label
            with self.assertRaisesRegex(EvidenceError, "sensitivity must be exactly"):
                validate_index(bad)

    def test_host_private_requires_collection_complete_true(self):
        evidence = host_labelled(self.active)
        validate_index(evidence)
        for flag in (False, None, "true", 1):
            evidence["collection_complete"] = flag
            with self.assertRaisesRegex(EvidenceError, "collection_complete is not true"):
                validate_index(evidence)
        evidence.pop("collection_complete")
        with self.assertRaisesRegex(EvidenceError, "collection_complete is not true"):
            validate_index(evidence)
        validate_index(evidence, require_complete=False)
        validate_index(self.active)  # synthetic evidence may omit the flag

    def test_duplicate_json_key_refused(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "dup.json"
            path.write_bytes(b'{"schema": "lapisid.baseline.v1", "case_id": "a", "case_id": "b", "observations": []}')
            with self.assertRaisesRegex(EvidenceError, "duplicate JSON object key"):
                read_json(path)
            nested = json.dumps(self.active).replace('"status": "observed"', '"status": "error", "status": "observed"', 1)
            path.write_text(nested, encoding="utf-8")
            with self.assertRaisesRegex(EvidenceError, "duplicate JSON object key"):
                read_json(path)

    def test_evidence_encodings(self):
        text = json.dumps(self.active)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "e.json"
            path.write_bytes(b"\xef\xbb\xbf" + text.encode("utf-8"))
            self.assertEqual(read_json(path), self.active)
            for encoded in (text.encode("utf-16"), text.encode("utf-16-le"), text.encode("utf-32")):
                path.write_bytes(encoded)
                with self.assertRaisesRegex(EvidenceError, "UTF-16/UTF-32"):
                    read_json(path)


class HonestyClassificationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.profile = load_profile(PROFILE)
        cls.baseline = synthetic_case(cls.profile)
        cls.active = synthetic_case(cls.profile, "active")

    def variants(self):
        missing = copy.deepcopy(self.active)
        missing.pop("sensitivity")
        lower = copy.deepcopy(self.active)
        lower["sensitivity"] = "synthetic"
        upper = copy.deepcopy(self.active)
        upper["sensitivity"] = "SYNTHETIC-PUBLIC"
        return {"label-missing": missing, "synthetic": lower, "SYNTHETIC-PUBLIC": upper,
                "host-private-synthetic-sources": host_labelled(self.active)}

    def test_classifier_never_calls_variants_host_collected(self):
        for name, evidence in self.variants().items():
            self.assertNotEqual(evidence_kind(evidence), "host-collected", name)
        self.assertEqual(evidence_kind(self.active), "synthetic")
        self.assertEqual(evidence_kind(host_labelled(self.active)), "unclassified")

    def test_classifier_requires_every_host_marker(self):
        labelled = host_labelled(self.active)
        for item in labelled["observations"]:
            item["source"] = "LAB-TEST-SOURCE"
        self.assertEqual(evidence_kind(labelled), "host-collected")
        for key, value in (("platform", "synthetic-lab"), ("collector", {"name": "other"}),
                           ("collector", None), ("sensitivity", "synthetic-public")):
            variant = copy.deepcopy(labelled)
            variant[key] = value
            self.assertNotEqual(evidence_kind(variant), "host-collected", key)
        variant = copy.deepcopy(labelled)
        variant["observations"][3]["source"] = "Synthetic-probe"
        self.assertEqual(evidence_kind(variant), "unclassified")

    def test_cli_variants_never_reported_host_collected(self):
        with tempfile.TemporaryDirectory() as folder:
            for name, evidence in self.variants().items():
                base = copy.deepcopy(self.baseline)
                for key in ("sensitivity", "platform", "collection_complete", "elevated", "collector"):
                    base.pop(key, None)
                    if key in evidence:
                        base[key] = evidence[key]
                after = copy.deepcopy(evidence)
                after.update(case_id="later-case", collected_at="2026-01-02T00:00:00Z")
                base_path = write_evidence(folder, f"{name}-base.json", base)
                active_path = write_evidence(folder, f"{name}-active.json", evidence)
                after_path = write_evidence(folder, f"{name}-after.json", after)
                for command, first, second in (("compare", base_path, active_path),
                                               ("persistence", active_path, after_path)):
                    refused = run_cli(command, first, second, PROFILE)
                    self.assertEqual(refused.returncode, 1, (name, command))
                    self.assertNotIn("host-collected", refused.stdout)
                    allowed = run_cli(command, first, second, PROFILE, "--allow-fixtures")
                    self.assertNotIn("host-collected", allowed.stdout, (name, command))
                    if name == "host-private-synthetic-sources":
                        self.assertIn("allow-fixtures", refused.stderr)
                        self.assertEqual(allowed.returncode, 0, allowed.stderr)
                        self.assertEqual(json.loads(allowed.stdout)["evidence_kind"],
                                         "unclassified-not-hardware-proof")
                    else:
                        self.assertIn("sensitivity must be exactly", refused.stderr)
                        self.assertEqual(allowed.returncode, 1)


class SummaryAndBaselineCliTests(unittest.TestCase):
    SENTINELS = ("LAPISID-SENTINEL-STRING-0001", "LAPISID-SENTINEL-NESTED-0002", "LAPISID-SENTINEL-LIST-0003",
                 "LAPISID-SENTINEL-ARRAY-0004", "LAPISID-SENTINEL-DEEP-0005", "LAPISID-SENTINEL-B64-0006",
                 "987654321")
    B64 = base64.b64encode(b"LAPISID-SENTINEL-B64-0006").decode("ascii")

    def evidence(self, complete=True):
        values = [
            "LAPISID-SENTINEL-STRING-0001",
            {"serial": "LAPISID-SENTINEL-NESTED-0002", "inner": {"list": ["LAPISID-SENTINEL-LIST-0003", 7]}},
            ["LAPISID-SENTINEL-ARRAY-0004", {"x": "LAPISID-SENTINEL-DEEP-0005"}],
            self.B64,
            987654321,
            True,
        ]
        observations = [{"path": f"lab.sentinel.{index}", "group": "lab.sentinel", "source": "LAB-TEST-SOURCE",
                         "status": "observed", "value": value, "note": "fixed note"}
                        for index, value in enumerate(values)]
        observations += [{"path": f"lab.{status}.0", "group": "lab", "source": "LAB-TEST-SOURCE",
                          "status": status, "value": None, "note": "System.UnauthorizedAccessException"}
                         for status in ("unavailable", "unsupported", "error", "absent")]
        return {
            "schema": "lapisid.baseline.v1", "case_id": "0123456789abcdef0123456789abcdef",
            "platform": "windows-x64", "collected_at": "2026-12-14T05:00:00.1234567Z",
            "sensitivity": "host-private", "collection_complete": complete, "elevated": None,
            "collector": {"name": "lapisid-read-only-baseline", "version": "0.2.0",
                          "source_sha256_lf": "0" * 64, "powershell": "5.1.19041.6456", "edition": "Desktop",
                          "process_64bit": True, "language_mode": "FullLanguage",
                          "switches": {"IncludeTpmPublic": False, "IncludeTpmCertificateMetadata": False,
                                       "IncludeFirmwareTableApi": False, "Force": False},
                          "commands": ["Get-CimInstance"]},
            "os_build": "19045", "observations": observations,
        }

    def assert_no_values(self, result):
        output = result.stdout + result.stderr
        for sentinel in self.SENTINELS:
            self.assertNotIn(sentinel, output)
        self.assertNotIn(self.B64, output)
        self.assertNotIn(self.B64[:16], output)

    def test_summary_never_prints_values(self):
        with tempfile.TemporaryDirectory() as folder:
            path = write_evidence(folder, "evidence.json", self.evidence())
            result = run_cli("summary", path)
        self.assert_no_values(result)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("collector.version: 0.2.0", result.stdout)
        self.assertIn("collection_complete: true", result.stdout)
        self.assertIn("status_counts: observed=6 unavailable=1 unsupported=1 error=1 absent=1", result.stdout)
        self.assertIn("observed\tlab.sentinel.0\tlab.sentinel\tLAB-TEST-SOURCE\tfixed note", result.stdout)
        self.assertIn("unsupported\tlab.unsupported.0", result.stdout)

    def test_incomplete_host_evidence_fails_without_printing_values(self):
        with tempfile.TemporaryDirectory() as folder:
            path = write_evidence(folder, "evidence.json", self.evidence(complete=False))
            for command in ("summary", "baseline"):
                result = run_cli(command, path)
                self.assert_no_values(result)
                self.assertEqual(result.returncode, 1, command)
                self.assertIn("incomplete", result.stderr)
            self.assertIn("lab.error.0", run_cli("summary", path).stdout)

    def test_baseline_reports_counts_and_digest_scope(self):
        with tempfile.TemporaryDirectory() as folder:
            path = write_evidence(folder, "evidence.json", self.evidence())
            result = run_cli("baseline", path)
        self.assert_no_values(result)
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["status_counts"],
                         {"observed": 6, "unavailable": 1, "unsupported": 1, "error": 1, "absent": 1})
        self.assertIs(report["collection_complete"], True)
        self.assertIsNone(report["elevated"])
        self.assertEqual(report["collector_version"], "0.2.0")
        self.assertIn("not the host", report["sha256_scope"])

    def test_baseline_and_summary_on_committed_fixture(self):
        for command in ("baseline", "summary"):
            result = run_cli(command, BASELINE_FIXTURE)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn("LAB-PHYSICAL", result.stdout)

    def test_main_reports_internal_errors_as_clean_fail(self):
        for error in (KeyError("storage.lab-x.serial"), TypeError("bad type"), IndexError("list index")):
            stdout, stderr = io.StringIO(), io.StringIO()
            argv = ["lapisid_diff.py", "compare", str(BASELINE_FIXTURE), str(BASELINE_FIXTURE), str(PROFILE),
                    "--allow-fixtures"]
            with mock.patch.object(sys, "argv", argv), \
                    mock.patch.object(lapisid_diff, "check_pair", side_effect=error), \
                    contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                code = lapisid_diff.main()
            self.assertEqual(code, 1)
            self.assertEqual(json.loads(stderr.getvalue())["result"], "FAIL")
            self.assertIn(type(error).__name__, stderr.getvalue())

    def test_deeply_nested_json_is_clean_fail_not_traceback(self):
        depth = 50000
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "deep.json"
            path.write_text('{"schema":' + "[" * depth + "]" * depth + "}", encoding="utf-8")
            for command in ("summary", "baseline"):
                result = run_cli(command, path)
                self.assertEqual(result.returncode, 1, command)
                self.assertNotIn("Traceback", result.stderr, command)
                report = json.loads(result.stderr)
                self.assertEqual(report["result"], "FAIL")
                self.assertIn("nesting too deep", report["reason"])
            result = run_cli("compare", path, path, PROFILE, "--allow-fixtures")
            self.assertEqual(result.returncode, 1)
            self.assertNotIn("Traceback", result.stderr)
            self.assertEqual(json.loads(result.stderr)["result"], "FAIL")

    def test_main_reports_recursion_error_as_clean_fail(self):
        stdout, stderr = io.StringIO(), io.StringIO()
        argv = ["lapisid_diff.py", "compare", str(BASELINE_FIXTURE), str(BASELINE_FIXTURE), str(PROFILE),
                "--allow-fixtures"]
        with mock.patch.object(sys, "argv", argv), \
                mock.patch.object(lapisid_diff, "check_pair", side_effect=RecursionError("too deep")), \
                contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = lapisid_diff.main()
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(stderr.getvalue())["result"], "FAIL")
        self.assertIn("RecursionError", stderr.getvalue())

    def test_empty_evidence_check_is_not_recursive(self):
        deep_empty, deep_real = [], ["x"]
        for _ in range(sys.getrecursionlimit() * 3):
            deep_empty, deep_real = [deep_empty, {"k": " "}], {"k": [deep_real]}
        self.assertTrue(is_empty_evidence(deep_empty))
        self.assertFalse(is_empty_evidence(deep_real))


class MacAndEkTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.profile = load_profile(PROFILE)

    def test_mac_accepts_exactly_three_forms(self):
        for text in ("02:10:20:30:40:50", "02-10-20-30-40-50", "021020304050", "02:1A:2B:3C:4D:5E".lower(),
                     "02-1A-2B-3C-4D-5E", "021A2B3C4D5E"):
            self.assertRegex(mac_normalize(text), r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
        self.assertEqual(mac_normalize("AA-BB-CC-DD-EE-FF"), "aa:bb:cc:dd:ee:ff")
        self.assertEqual(mac_normalize("AABBCCDDEEFF"), "aa:bb:cc:dd:ee:ff")

    def test_mac_rejects_everything_else(self):
        for text in ("02:10-20:30-40:50", "0-2-1-0-2-0-3-0-4-0-5-0", "0210:2030:4050", "02102030405",
                     "0210203040500", "0210.2030.4050", "02 10 20 30 40 50", "02:10:20:30:40:5g",
                     " 02:10:20:30:40:50", "02:10:20:30:40:50\n", "", "None"):
            with self.assertRaisesRegex(EvidenceError, "invalid MAC syntax"):
                mac_normalize(text)

    def test_mac_rejects_non_string_json_values(self):
        # str(123456789012) has exactly 12 digits; it must not pass as a PermanentAddress.
        for value in (123456789012, 210203040500, 2.5e11, True, None, ["021020304050"],
                      {"mac": "02:10:20:30:40:50"}, b"021020304050"):
            with self.assertRaisesRegex(EvidenceError, "invalid MAC syntax"):
                mac_normalize(value)
        baseline = synthetic_case(self.profile)
        active = synthetic_case(self.profile, "active")
        set_value(active, "nic.permanent", value=123456789012)
        with self.assertRaisesRegex(EvidenceError, "invalid MAC syntax"):
            check_pair(baseline, active, self.profile)

    def test_permanent_address_form_passes_compare(self):
        baseline = synthetic_case(self.profile)
        active = synthetic_case(self.profile, "active")
        logical = self.profile["network"]["adapters"][0]["logical_mac"]
        set_value(active, "nic.permanent", value=logical.replace(":", "").upper())
        set_value(active, "nic.active", value=logical.replace(":", "-").upper())
        check_pair(baseline, active, self.profile)

    def test_ek_blob_and_pem_share_one_fingerprint(self):
        from cryptography.hazmat.primitives import serialization
        pem = self.profile["tpm"]["rsa_ek_public_pem"]
        physical, logical = synthetic_ek_values(self.profile)
        self.assertEqual(ek_public_spki_sha256(pem), ek_public_spki_sha256(logical))
        self.assertNotEqual(ek_public_spki_sha256(physical), ek_public_spki_sha256(logical))
        key = serialization.load_pem_public_key(pem.encode("ascii"))
        pkcs1 = key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.PKCS1).decode("ascii")
        self.assertEqual(ek_public_spki_sha256(pkcs1), ek_public_spki_sha256(pem))
        self.assertEqual(len(base64.b64decode(rsa_public_blob_b64(key))), 24 + 3 + 256)

    def test_ek_rejects_non_rsa_and_malformed_blobs(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        ec_pem = ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode("ascii")
        raw = base64.b64decode(synthetic_ek_values(self.profile)[1])
        rsa2 = struct.pack("<I", 0x32415352) + raw[4:]
        for value in (ec_pem, "LAB-SYNTHETIC-BASELINE-PUBLIC-KEY-NOT-FOR-CRYPTO",
                      base64.b64encode(rsa2).decode("ascii"), base64.b64encode(raw[:20]).decode("ascii"),
                      base64.b64encode(raw[:-1]).decode("ascii"), "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----"):
            with self.assertRaisesRegex(EvidenceError, "tpm.ek.rsa_public"):
                ek_public_spki_sha256(value)


class StorageBindingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.profile = load_profile(PROFILE)

    def rebind(self, devices):
        profile = copy.deepcopy(self.profile)
        for key in [key for key in profile["expected_views"] if key.startswith("storage.lab-")]:
            del profile["expected_views"][key]
        profile["storage"]["devices"] = devices
        for device in devices:
            profile["expected_views"][f"storage.{device['binding_id']}.serial"] = device_instance_marker(
                device["binding_id"], device["serial"])
        profile["expected_views"]["storage.serial"] = devices[0]["serial"]
        validate_profile(profile)
        return profile

    def test_single_controller_profile(self):
        profile = self.rebind(copy.deepcopy(self.profile["storage"]["devices"][:1]))
        self.assertEqual(len(negative_controls(profile)), 11)
        rows = check_pair(synthetic_case(profile), synthetic_case(profile, "active"), profile)
        storage_rows = [row["path"] for row in rows if row["path"].startswith("storage.lab-")]
        self.assertEqual(storage_rows, ["storage.lab-nvme-boot.serial"])

    def test_renamed_bindings_come_from_profile(self):
        devices = copy.deepcopy(self.profile["storage"]["devices"])
        devices[0]["binding_id"], devices[1]["binding_id"] = "lab-ssd-a", "lab-ssd-b"
        profile = self.rebind(devices)
        self.assertEqual(len(negative_controls(profile)), 11)
        with tempfile.TemporaryDirectory() as folder:
            profile_path = write_evidence(folder, "profile.json", profile)
            result = run_cli("self-test", profile_path)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("Traceback", result.stderr)


class FixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.profile = load_profile(PROFILE)

    def test_committed_fixtures_match_generator(self):
        expected = {BASELINE_FIXTURE: synthetic_case(self.profile), LEAK_FIXTURE: negative_leak_case(self.profile)}
        for path, payload in expected.items():
            # The working tree may be CRLF under core.autocrlf; the content must still be identical.
            text = path.read_bytes().decode("utf-8").replace("\r\n", "\n")
            self.assertEqual(text, json_text(payload), path.name)

    def test_fixture_command_writes_lf_into_new_directory_with_non_ansi_path(self):
        env = {key: value for key, value in os.environ.items() if key not in ("PYTHONIOENCODING", "PYTHONUTF8")}
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder) / "dir 文 x" / "nested" / "baseline.json"
            result = run_cli("fixture", PROFILE, output, env=env)
            self.assertEqual(result.returncode, 0, result.stderr)
            data = output.read_bytes()
        self.assertNotIn(b"\r", data)
        self.assertEqual(data.decode("utf-8"), json_text(synthetic_case(self.profile)))

    def test_generator_from_profile_is_deterministic_and_keeps_profile(self):
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder) / "new" / "fixtures"
            command = [sys.executable, str(ROOT / "tools/generate_lab_fixture.py"), str(output),
                       "--from-profile", str(PROFILE)]
            result = subprocess.run(command, text=True, encoding="utf-8", capture_output=True, check=False)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse((output / "lab-profile.json").exists())
            for name in ("baseline.example.json", "negative-leak.example.json"):
                committed = (ROOT / "tests/fixtures" / name).read_bytes().replace(b"\r\n", b"\n")
                self.assertEqual((output / name).read_bytes(), committed, name)

    @unittest.skipUnless(sys.version_info >= (3, 11), "python -P needs Python 3.11+")
    def test_generator_imports_under_safe_path(self):
        command = [sys.executable, "-P", str(ROOT / "tools/generate_lab_fixture.py"), "--help"]
        result = subprocess.run(command, text=True, encoding="utf-8", capture_output=True, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
