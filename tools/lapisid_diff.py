#!/usr/bin/env python3
"""Independent fail-closed evidence comparison and synthetic negative controls.

Baseline/active evidence must be produced independently by the collector. A
profile supplies expected values to the checker only; it never substitutes for
an active hardware observation. Synthetic fixtures are labelled as such.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import re
import sys
import uuid
from pathlib import Path

_TOOLS_DIR = Path(__file__).resolve().parent
if str(_TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(_TOOLS_DIR))
from lapisid_profiles import ProfileError, format_smbios_uuid, load_profile

SCHEMA = "lapisid.baseline.v1"
REPORT = "lapisid.differential.v1"
MAC_RE = re.compile(r"^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$")


class EvidenceError(ValueError):
    """Evidence is incomplete, unsafe to compare, or demonstrates a leak."""


def envelope(observations, case_id, mode="baseline", synthetic=True):
    return {
        "schema": SCHEMA, "case_id": case_id, "mode": mode,
        "platform": "synthetic-lab" if synthetic else "windows-x64",
        "collected_at": "2026-01-01T00:00:00Z", "disposition": "reference",
        "sensitivity": "synthetic-public" if synthetic else "host-private",
        "observations": observations,
    }


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def read_json(path):
    with Path(path).open("r", encoding="utf-8") as stream:
        data = json.load(stream)
    if not isinstance(data, dict):
        raise EvidenceError("evidence must be a JSON object")
    validate_index(data)
    return data


def validate_index(evidence):
    if evidence.get("schema") != SCHEMA:
        raise EvidenceError("unsupported evidence schema")
    if not isinstance(evidence.get("case_id"), str) or not evidence["case_id"]:
        raise EvidenceError("case_id is required")
    if not isinstance(evidence.get("observations"), list):
        raise EvidenceError("observations array is required")
    index = {}
    for item in evidence["observations"]:
        if not isinstance(item, dict):
            raise EvidenceError("observation entries must be objects")
        path = item.get("path")
        if not isinstance(path, str) or not path:
            raise EvidenceError("invalid observation path")
        if not isinstance(item.get("source"), str) or not item["source"]:
            raise EvidenceError(f"{path}: explicit source required")
        if not isinstance(item.get("status"), str):
            raise EvidenceError(f"{path}: status required")
        if path in index:
            raise EvidenceError(f"{path}: duplicate path; use distinct query paths")
        if item["status"] == "observed" and item.get("value") in (None, ""):
            raise EvidenceError(f"{path}: observed value missing")
        if item.get("relation") == "same_physical" or item.get("physical_fallback"):
            raise EvidenceError(f"{path}: explicit physical leak/fallback flag")
        index[path] = item
    return index


def observation(evidence, path):
    matches = [item for item in evidence["observations"] if item.get("path") == path]
    if len(matches) != 1:
        raise EvidenceError(f"{path}: expected one observation, got {len(matches)}")
    item = matches[0]
    if item["status"] != "observed":
        raise EvidenceError(f"{path}: {item['status']}; not a successful reading")
    value = item.get("value")
    if value is None or value == "":
        raise EvidenceError(f"{path}: no observed value")
    return value


def storage_derived(binding, serial):
    """Synthetic derived-ID fixture marker, not a Windows PnP algorithm."""
    from lapisid_profiles import device_instance_marker
    return device_instance_marker(binding, serial)


def ek_transform(value):
    """PEM-encoding digest for synthetic transforms; not a TPM Name."""
    return "sha256:" + hashlib.sha256(str(value).encode("utf-8")).hexdigest()


def mac_normalize(value):
    """Lenient syntax normalization; applied to both the physical baseline and the active value."""
    text = str(value).lower().replace("-", ":")
    if not MAC_RE.fullmatch(text):
        raise EvidenceError("invalid MAC syntax")
    return text


def enforce_logical_mac(value):
    """Strict: the ACTIVE logical MAC must be locally administered unicast."""
    text = mac_normalize(value)
    first = int(text[:2], 16)
    if first & 1 or not first & 2:
        raise EvidenceError("active MAC is not locally administered unicast")
    return text


def pair_changed(baseline, active, path, expected, transform=canonical):
    before = transform(observation(baseline, path))
    after = transform(observation(active, path))
    if before == after:
        raise EvidenceError(f"{path}: physical value remains visible")
    expected_value = transform(expected)
    if after != expected_value:
        raise EvidenceError(f"{path}: active value differs from logical profile")
    return {"path": path, "transform": transform.__name__, "change": "pass", "expected": "pass"}


def pair_same(first, second, path):
    if observation(first, path) != observation(second, path):
        raise EvidenceError(f"{path}: functional field changed without authorization")
    return {"path": path, "immutability": "pass"}


def check_pair(baseline, active, profile):
    """Validate scoped changed and immutable paths. No persistence claim here."""
    validate_index(active)
    expected = profile["expected_views"]
    result = []
    result.append(pair_changed(baseline, active, "wmi.system.uuid", profile["smbios"]["uuid"], lambda value: str(value).lower()))
    raw_uuid = observation(active, "raw.smbios.uuid_le")
    if len(raw_uuid) != 32:
        raise EvidenceError("logical SMBIOS UUID field-order invalid")
    if uuid.UUID(bytes_le=bytes.fromhex(raw_uuid)) != uuid.UUID(profile["smbios"]["uuid"]):
        raise EvidenceError("SMBIOS raw and displayed UUID are inconsistent")
    result.append({"path": "raw.smbios.uuid_le", "byte_order_consistency": "pass"})

    for path in ("wmi.system.serial", "pnp.system.serial"):
        result.append(pair_changed(baseline, active, path, profile["smbios"]["system"]["serial"]))
    for group in ("system", "baseboard", "chassis"):
        path = f"smbios.{group}.serial"
        result.append(pair_changed(baseline, active, path, expected[path]))

    result.append(pair_changed(baseline, active, "tpm.ek.rsa_public",
                                 profile["tpm"]["rsa_ek_public_pem"], ek_transform))
    # Certificate disposition is a policy, not an observed-value transform.
    cert = validate_index(active).get("tpm.cert.endorsement")
    if cert is None:
        raise EvidenceError("TPM certificate disposition missing")
    if profile["tpm"]["certificate_policy"] == "absent":
        if cert["status"] != "absent":
            raise EvidenceError("TPM certificate must be absent, not a physical certificate leak")
    else:
        cert_value = observation(active, "tpm.cert.endorsement")
        expected_issuer = profile["tpm"].get("certificate_issuer")
        if not expected_issuer:
            raise EvidenceError("internal-lab certificate policy requires tpm.certificate_issuer in the profile")
        if not isinstance(cert_value, dict) or str(cert_value.get("issuer", "")) != expected_issuer:
            raise EvidenceError("TPM certificate issuer must exactly match the declared internal-lab issuer")
    result.append({"path": "tpm.cert.endorsement", "policy": "pass"})
    result.append(pair_changed(baseline, active, "tpm.properties.manufacturer",
                               profile["tpm"]["vendor_identity"]))
    result.append(pair_changed(baseline, active, "smbios.bios", profile["smbios"]["bios"]))
    result.append(pair_changed(baseline, active, "cpu.brand_string", profile["cpu"]["brand_string"]))
    result.append(pair_changed(baseline, active, "smbios.type4.version", profile["smbios"]["processor"]["version"]))
    if observation(active, "cpu.functional_policy") != "read-through":
        raise EvidenceError("CPU functional policy is not read-through")

    for binding in ("lab-nvme-boot", "lab-raid-array"):
        path = f"storage.{binding}.serial"
        result.append(pair_changed(baseline, active, path, expected[path]))
    result.append(pair_same(baseline, active, "storage.geometry"))
    result.append(pair_changed(baseline, active, "usb.serial", profile["usb"]["devices"][0]["serial"]))
    logical_mac = mac_normalize(profile["network"]["adapters"][0]["logical_mac"])
    for path in ("nic.active", "nic.permanent"):
        enforce_logical_mac(observation(active, path))
        before = mac_normalize(observation(baseline, path))
        after = mac_normalize(observation(active, path))
        if before == after:
            raise EvidenceError(f"{path}: physical value remains visible")
        if after != logical_mac:
            raise EvidenceError(f"{path}: active value differs from logical profile")
        result.append({"path": path, "transform": "mac_transform", "change": "pass", "expected": "pass"})
    result.append(pair_changed(baseline, active, "gpu.display_name", profile["gpu"]["display_name"]))
    result.append(pair_same(baseline, active, "gpu.pci_functional_ids"))
    return result


def check_persistence(first, second, profile):
    validate_index(second)
    result = []
    for path in ("wmi.system.uuid", "wmi.system.serial", "smbios.baseboard.serial",
                 "smbios.chassis.serial", "tpm.ek.rsa_public", "usb.serial",
                 "storage.lab-nvme-boot.serial", "storage.lab-raid-array.serial",
                 "nic.active", "nic.permanent"):
        before = observation(first, path)
        after = observation(second, path)
        if canonical(before) != canonical(after):
            raise EvidenceError(f"{path}: logical value changed across reboot")
        result.append({"path": path, "stable": "pass"})
    return result


def synthetic_case(profile, mode="baseline"):
    views = profile["expected_views"]
    before = mode == "baseline"
    phys = lambda logical, alternate: alternate if before else logical
    mac = phys(profile["network"]["adapters"][0]["logical_mac"], "02:10:20:30:40:50")
    storage = {binding: phys(views[f"storage.{binding}.serial"],
                             storage_derived(binding, f"LAB-PHYSICAL-{binding}"))
               for binding in ("lab-nvme-boot", "lab-raid-array")}
    obs = [
        {"path": "wmi.system.uuid", "value": phys(profile["smbios"]["uuid"], "10000000-2000-4000-8000-000000000001")},
        {"path": "raw.smbios.uuid_le", "value": phys(format_smbios_uuid(profile["smbios"]["uuid"]), format_smbios_uuid("10000000-2000-4000-8000-000000000001"))},
        {"path": "wmi.system.serial", "value": phys(profile["smbios"]["system"]["serial"], "LAB-PHYSICAL-SYSTEM")},
        {"path": "pnp.system.serial", "value": phys(profile["smbios"]["system"]["serial"], "LAB-PHYSICAL-SYSTEM")},
        *[{"path": f"smbios.{group}.serial", "value": phys(views[f"smbios.{group}.serial"], storage_derived(group, "LAB-PHYSICAL-SMBIOS"))} for group in ("system", "baseboard", "chassis")],
        {"path": "tpm.ek.rsa_public", "value": phys(profile["tpm"]["rsa_ek_public_pem"], "LAB-SYNTHETIC-BASELINE-PUBLIC-KEY-NOT-FOR-CRYPTO")},
        {"path": "tpm.properties.manufacturer", "value": phys(profile["tpm"]["vendor_identity"], {"manufacturer": "LAB-BASELINE", "vendor_string": "LAB-BASELINE", "firmware_version": "LAB-BASELINE"})},
        {"path": "smbios.bios", "value": phys(profile["smbios"]["bios"], {"vendor": "LAB-BASELINE", "version": "LAB-BASELINE", "release_date": "LAB-BASELINE"})},
        {"path": "cpu.brand_string", "value": phys(profile["cpu"]["brand_string"], "LAB-BASELINE-PROCESSOR")},
        {"path": "smbios.type4.version", "value": phys(profile["smbios"]["processor"]["version"], "LAB-BASELINE-PROCESSOR")},
        {"path": "cpu.functional_policy", "value": "read-through"},
        {"path": "usb.serial", "value": phys(profile["usb"]["devices"][0]["serial"], "LAB-PHYSICAL-USB")},
        {"path": "nic.active", "value": mac}, {"path": "nic.permanent", "value": mac},
        {"path": "gpu.display_name", "value": phys(profile["gpu"]["display_name"], "LAB-BASELINE-GPU")},
        {"path": "gpu.pci_functional_ids", "value": "LAB-VENDOR/LAB-DEVICE"},
        {"path": "storage.geometry", "value": "LAB-UNCHANGED-GEOMETRY"},
        *[{"path": f"storage.{binding}.serial", "value": value} for binding, value in storage.items()],
        {"path": "tpm.cert.endorsement", "status": "absent", "value": None},
    ]
    for item in obs:
        item.update(group=item["path"], source="synthetic-fixture", status=item.get("status", "observed"))
    return envelope(obs, f"synthetic-{mode}", mode)


def make_case(mode, profile):
    return synthetic_case(profile, mode)


def negative_controls(profile):
    base = synthetic_case(profile)
    good = synthetic_case(profile, "active")
    check_pair(base, good, profile)
    failures = []
    mutations = {
        "uuid-byte-order": ("raw.smbios.uuid_le", lambda item: {**item, "value": item["value"][::-1]}),
        "smbios-serial-leak": ("wmi.system.serial", lambda item: {**item, "value": "LAB-PHYSICAL-SYSTEM"}),
        "storage-leak": ("storage.lab-nvme-boot.serial", lambda item: {**item, "value": storage_derived("lab-nvme-boot", "LAB-PHYSICAL-lab-nvme-boot")}),
        "missing-storage": ("storage.lab-nvme-boot.serial", lambda item: {**item, "status": "unsupported", "value": None}),
        "storage-derived-leak": ("storage.lab-raid-array.serial", lambda item: {**item, "relation": "same_physical"}),
        "usb-leak": ("usb.serial", lambda item: {**item, "value": "LAB-PHYSICAL-USB"}),
        "explicit-ek-leak": ("tpm.ek.rsa_public", lambda item: {**item, "value": "LAB-SYNTHETIC-BASELINE-PUBLIC-KEY-NOT-FOR-CRYPTO"}),
        "tpm-cert-leak": ("tpm.cert.endorsement", lambda item: {**item, "status": "observed", "value": {"issuer": "LAB-PHYSICAL-OEM"}}),
        "mac-leak": ("nic.permanent", lambda item: {**item, "value": "02:10:20:30:40:50"}),
        "mac-invalid": ("nic.active", lambda item: {**item, "value": "03:00:00:00:00:01"}),
    }
    for name, (path, mutate) in mutations.items():
        bad = copy.deepcopy(good)
        for index, item in enumerate(bad["observations"]):
            if item["path"] == path:
                bad["observations"][index] = mutate(item)
                break
        try:
            check_pair(base, bad, profile)
        except EvidenceError:
            pass
        else:
            failures.append(f"undetected negative control: {name}")
    if failures:
        raise EvidenceError("\n".join(failures))
    return list(mutations)


def write_json(path, payload):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for command, help_text in (
        ("baseline", "validate/fingerprint baseline evidence, no objective success verdict"),
        ("compare", "compare independently collected baseline and active evidence"),
        ("persistence", "compare active evidence before and after reboot"),
        ("self-test", "run synthetic leak and fail-closed negative controls"),
        ("fixture", "create a synthetic baseline fixture, not host data"),
    ):
        sub = commands.add_parser(command, help=help_text)
        if command == "baseline":
            sub.add_argument("baseline", type=Path)
        elif command in ("compare", "persistence"):
            sub.add_argument("baseline" if command == "compare" else "before", type=Path)
            sub.add_argument("active" if command == "compare" else "after", type=Path)
            sub.add_argument("profile", type=Path)
            sub.add_argument("--allow-fixtures", action="store_true", help="explicitly permit synthetic-labelled evidence")
        else:
            sub.add_argument("profile", type=Path)
        if command == "fixture":
            sub.add_argument("output", type=Path)
    args = parser.parse_args()
    try:
        if args.command == "baseline":
            evidence = read_json(args.baseline)
            print(json.dumps({"case_id": evidence["case_id"], "observations": len(evidence["observations"]),
                              "sha256": hashlib.sha256(canonical(evidence).encode()).hexdigest(),
                              "status": "syntax-valid; scope and hardware success not evaluated"}, indent=2))
            return 0
        profile = load_profile(args.profile)
        if args.command == "self-test":
            print(json.dumps({"result": "PASS_NEGATIVE_CONTROLS", "detected": negative_controls(profile)}, indent=2))
            return 0
        if args.command == "fixture":
            write_json(args.output, synthetic_case(profile))
            print(f"Synthetic fixture written to {args.output}; not host-collected evidence")
            return 0
        first = read_json(args.baseline if args.command == "compare" else args.before)
        second = read_json(args.active if args.command == "compare" else args.after)
        for evidence in (first, second):
            if not args.allow_fixtures and evidence.get("sensitivity") == "synthetic-public":
                raise EvidenceError("synthetic evidence requires --allow-fixtures; never present it as hardware proof")
        if args.command == "compare":
            result = check_pair(first, second, profile)
            kind = "mediation"
        else:
            result = check_persistence(first, second, profile)
            kind = "persistence"
        synthetic = args.allow_fixtures and any(e.get("sensitivity") == "synthetic-public" for e in (first, second))
        print(json.dumps({"schema": REPORT, "test": kind,
                          "evidence_kind": "synthetic-only" if synthetic else "host-collected-scoped",
                          "coverage": result,
                          "persistence": "not_tested" if kind == "mediation" else "pass_scoped",
                          "compatibility": "not_tested"}, indent=2))
        return 0
    except (OSError, UnicodeError, ValueError, ProfileError) as exc:
        print(json.dumps({"result": "FAIL", "reason": str(exc)}, indent=2), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
