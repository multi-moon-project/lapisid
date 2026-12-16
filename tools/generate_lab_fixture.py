#!/usr/bin/env python3
"""Generate fresh synthetic LAB-* profile and negative-control fixtures.

No host inventory is read. A temporary RSA private key is discarded and never
written; only public, non-credential test material enters fixture files.
"""

from __future__ import annotations

import argparse
import hashlib
import secrets
import sys
import uuid
from pathlib import Path

# tools/ goes on sys.path BEFORE the sibling imports, so they also work under `python -P`.
_TOOLS_DIR = Path(__file__).resolve().parent
if str(_TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(_TOOLS_DIR))

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from lapisid_diff import negative_leak_case, synthetic_case
from lapisid_profiles import configure_console, device_instance_marker, load_profile, write_json_lf


def derived(binding, value):
    return device_instance_marker(binding, value)


def profile_fixture(case="lab-profile-001"):
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_pem = private_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("ascii")
    del private_key
    # Documentation-only locally administered unicast synthetic MAC.
    octets = bytearray(secrets.token_bytes(6))
    octets[0] = (octets[0] | 0x02) & 0xFE
    mac = ":".join(f"{byte:02x}" for byte in octets)
    text = lambda group, field: f"LAB-{case.upper()}-{group}-{field}"
    storage = [
        {"binding_id": binding, "role": role,
         "model": text("NVME" if "nvme" in binding else "STORAGE", "MODEL"),
         "serial": f"LAB-{binding.upper()}-SERIAL", "namespace_id": None}
        for binding, role in (("lab-nvme-boot", "nvme-controller"),
                              ("lab-raid-array", "raid-array"))
    ]
    p = {
        "schema_version": 2, "profile_id": case, "mode": "stable",
        "physical_identity_fallback": False, "sensitivity": "synthetic-public",
        "tpm": {
            "identity_profile": f"tpm-logical-{case}", "rsa_ek_public_pem": public_pem,
            "certificate_policy": "absent",
            "vendor_identity": {"manufacturer": text("TPM", "MANUFACTURER"),
                                "vendor_string": text("TPM", "VENDOR"),
                                "firmware_version": text("TPM", "FW")},
            "unaudited_command_policy": "fail-closed",
        },
        "smbios": {
            "identity_profile": f"smbios-logical-{case}", "uuid": str(uuid.uuid4()),
            "bios": {"vendor": text("BIOS", "VENDOR"), "version": text("BIOS", "VERSION"),
                     "release_date": text("BIOS", "DATE")},
            "system": {key: text("SYSTEM", key.upper()) for key in
                       ("manufacturer", "product_name", "version", "serial", "sku", "family")},
            "baseboard": {key: text("BASEBOARD", key.upper()) for key in
                          ("manufacturer", "product", "version", "serial", "asset_tag")},
            "chassis": {key: text("CHASSIS", key.upper()) for key in
                        ("manufacturer", "version", "serial", "asset_tag")},
            "processor": {"manufacturer": text("CPU", "VENDOR"), "version": f"LAPISID-{case}-CPU"},
            "audit_oem_strings": True,
        },
        "cpu": {"identity_profile": f"cpu-logical-{case}", "brand_string": f"LAPISID-{case}-PROCESSOR",
                "psn": "not_available", "ppn": "not_available", "pat": "not_available",
                "functional_policy": "read-through"},
        "storage": {"identity_profile": f"storage-logical-{case}", "enabled": True,
                    "controller_selector": "lab-unselected", "controller_revision": "unverified",
                    "coverage_document": "docs/05-storage-command-coverage.md",
                    "unaudited_command_policy": "fail-closed", "devices": storage},
        "usb": {"identity_profile": f"usb-logical-{case}", "unaudited_descriptor_policy": "fail-closed",
                "devices": [{"binding_id": "lab-usb-hid", "class": "hid", "serial": text("USB", "SERIAL")}]},
        "network": {"identity_profile": f"network-logical-{case}", "adapters": [{"binding_id": "lab-nic", "logical_mac": mac}],
                    "unaudited_read_policy": "fail-closed"},
        "gpu": {"identity_profile": f"gpu-logical-{case}", "policy": "compatibility-baseline",
                "display_name": f"LAPISID-{case}-GPU"},
        "expected_views": {
            "smbios.system.serial": text("SYSTEM", "SERIAL"), "smbios.uuid": "",
            "storage.serial": storage[0]["serial"], "network.mac": mac,
            "tpm.ek.rsa_sha256": hashlib.sha256(public_pem.encode()).hexdigest(),
        },
    }
    p["expected_views"]["smbios.uuid"] = p["smbios"]["uuid"]
    for binding in ("system", "baseboard", "chassis"):
        p["expected_views"][f"smbios.{binding}.serial"] = derived(binding, p["smbios"][binding]["serial"])
    for device in storage:
        p["expected_views"][f"storage.{device['binding_id']}.serial"] = derived(device["binding_id"], device["serial"])
    p["expected_views"][f"usb.{p['usb']['devices'][0]['binding_id']}.serial"] = derived(
        p["usb"]["devices"][0]["binding_id"], p["usb"]["devices"][0]["serial"])
    return p


def write_example_fixtures(profile, output_dir):
    """Deterministic example evidence derived from an existing profile (LF, UTF-8)."""
    baseline_path = Path(output_dir) / "baseline.example.json"
    leak_path = Path(output_dir) / "negative-leak.example.json"
    write_json_lf(baseline_path, synthetic_case(profile))
    write_json_lf(leak_path, negative_leak_case(profile))
    return baseline_path, leak_path


def main():
    configure_console()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output_dir", type=Path)
    parser.add_argument("--from-profile", type=Path, metavar="PROFILE",
                        help="do not create a new profile; regenerate only the two example fixtures "
                             "deterministically from this existing synthetic profile")
    args = parser.parse_args()
    if args.from_profile is not None:
        baseline_path, leak_path = write_example_fixtures(load_profile(args.from_profile), args.output_dir)
        print(f"Regenerated synthetic example fixtures from {args.from_profile}: {baseline_path}, {leak_path}")
        print("No host identity was read; the profile was not changed.")
        return 0
    profile = profile_fixture()
    profile_path = args.output_dir / "lab-profile.json"
    write_json_lf(profile_path, profile)
    baseline_path, leak_path = write_example_fixtures(profile, args.output_dir)
    print(f"Generated synthetic-only fixtures: {profile_path}, {baseline_path}, {leak_path}")
    print("No host identity was read and no private key was persisted.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
