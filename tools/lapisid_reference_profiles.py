#!/usr/bin/env python3
"""Validate HMAC-authenticated CPU reference bundles using only stdlib and the project JSON reader.

No processor query or measurement is performed. Keys are read from explicitly
provisioned files outside Git. A valid MAC does not prove that the source data
is a native capture; model and capture-state checks remain mandatory.

Bundle format v2 also signs the reference platform's LP topology; v1 bundles
are refused, with no downgrade path (docs/16 section 1).
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import hmac
import json
import sys
from pathlib import Path

# This file and its helper are trusted project code. Explicit resolution also
# keeps imports intentional when Python is launched in isolated mode (-I).
TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

from lapisid_profiles import (
    ProfileError, configure_console, json_text, read_utf8_json,
    _validate_types,
)

REFERENCE_SCHEMA_PATH = Path(__file__).resolve().parent.parent / "schemas" / "cpu-reference.schema.json"
REFERENCE_SCHEMA = read_utf8_json(REFERENCE_SCHEMA_PATH)
INTERFACE_LEAF_BASE = 0x40000000
INTERFACE_LEAF_COUNT = 256
# Format v2 signs the reference platform's LP topology (docs/18 §12). The
# domain names the version, so no v1 MAC verifies as v2.
BUNDLE_SCHEMA_VERSION = 2
AUTH_DOMAIN = b"LAPISID-CPU-REFERENCE-V2\x00"
# LAPISID_LP_MAX_COUNT in src/vmm/core/lp_state.h.
LP_MAX_COUNT = 4096
# CPUID Fn0000_0001_EDX[28], HTT.
LEAF1_EDX_HTT = 1 << 28


class ReferenceProfileError(ValueError):
    """The bundle is not valid for the selected reference model."""


def _check_schema(value, schema, root):
    errors = _validate_types(value, schema, root=root)
    if errors:
        raise ReferenceProfileError("; ".join(errors))


def _canonical_payload(payload):
    return json.dumps(payload, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True).encode("ascii")


def _payload_mac(payload, key):
    return hmac.new(key, AUTH_DOMAIN + _canonical_payload(payload), hashlib.sha256).hexdigest()


def _require_u32(value, path):
    if type(value) is not int or not 0 <= value <= 0xFFFFFFFF:
        raise ReferenceProfileError(f"{path}: expected one uint32 value")


def _validate_registers(registers, path):
    for register in ("eax", "ebx", "ecx", "edx"):
        _require_u32(registers[register], f"{path}.{register}")


def _vendor_bytes(model):
    return bytes.fromhex(model["vendor_id"])


def _capture_vendor_bytes(capture):
    leaf0 = capture["leaf0"]
    return b"".join(leaf0[register].to_bytes(4, "little")
                    for register in ("ebx", "edx", "ecx"))


def _validate_svm_topology(leaf1, topology):
    """Refuse a topology that the SVM gate can never accept with this leaf 1.

    These are the gate's LP-set rules (svm_capability.h step 3) applied to the
    profile itself, after AMD64 APM Vol. 3 Table E-5, E.4.7 and E.5.2: with HTT
    set, NC + 1 equals LogicalProcessorCount and NC is at least 1; with HTT
    clear, NC is 0; 2^ApicIdSize holds NC + 1 IDs (ApicIdSize 0 makes every LP
    a package of its own); and the LP count is whole packages of NC + 1.
    Other bits of Fn8000_0008_ECX are not interpreted; the gate compares all 32.
    """
    ecx = topology["address_leaf_ecx"]
    threads = (ecx & 0xFF) + 1
    apic_id_size = (ecx >> 12) & 0xF
    if leaf1["edx"] & LEAF1_EDX_HTT:
        if threads < 2 or (leaf1["ebx"] >> 16) & 0xFF != threads:
            raise ReferenceProfileError(
                "topology.address_leaf_ecx: with HTT set, NC must be at least 1 and "
                "NC + 1 must equal capture.leaf1 LogicalProcessorCount")
    elif threads != 1:
        raise ReferenceProfileError(
            "topology.address_leaf_ecx: with HTT clear in capture.leaf1, NC must be 0")
    if (1 << apic_id_size) < threads:
        raise ReferenceProfileError(
            "topology.address_leaf_ecx: ApicIdSize too small for NC + 1 threads per package")
    if topology["logical_processor_count"] % threads != 0:
        raise ReferenceProfileError(
            "topology.logical_processor_count must be whole packages of NC + 1 threads")


def _validate_topology(model, capture, topology):
    count = topology["logical_processor_count"]
    if type(count) is not int or not 1 <= count <= LP_MAX_COUNT:
        raise ReferenceProfileError(
            f"topology.logical_processor_count: expected 1..{LP_MAX_COUNT} logical processors")
    _require_u32(topology["address_leaf_ecx"], "topology.address_leaf_ecx")
    if model["backend"] == "svm":
        _validate_svm_topology(capture["leaf1"], topology)


def validate_reference_payload(payload):
    """Reject malformed, incomplete, or wrongly matched reference datasets."""
    _check_schema(payload, REFERENCE_SCHEMA["$defs"]["payload"], REFERENCE_SCHEMA)
    _require_u32(payload["model"]["signature"], "model.signature")
    _require_u32(payload["model"]["microcode_revision"], "model.microcode_revision")
    _validate_registers(payload["capture"]["leaf0"], "capture.leaf0")
    _validate_registers(payload["capture"]["leaf1"], "capture.leaf1")
    for index, entry in enumerate(payload["interface_responses"]):
        _require_u32(entry["leaf"], f"interface_responses[{index}].leaf")
        _require_u32(entry["subleaf"], f"interface_responses[{index}].subleaf")
        _validate_registers(entry["result"], f"interface_responses[{index}].result")
    model = payload["model"]
    capture = payload["capture"]
    entries = payload["interface_responses"]
    if model["signature"] == 0 or model["signature"] != capture["leaf1"]["eax"]:
        raise ReferenceProfileError("model.signature must be nonzero and match capture.leaf1.eax")
    if model["vendor_id"] == "00" * 12 or _vendor_bytes(model) != _capture_vendor_bytes(capture):
        raise ReferenceProfileError("model.vendor_id must match capture.leaf0")
    if capture["leaf0"]["eax"] < 1:
        raise ReferenceProfileError("capture.leaf0.eax must advertise leaf 1")
    if capture["leaf1"]["ecx"] & 0x80000000:
        raise ReferenceProfileError("capture has hypervisor-present set; not a native reference")
    if model["sensitivity"] == "host-private" and model["firmware_sha256"] == "00" * 32:
        raise ReferenceProfileError("host-private reference requires a firmware digest")
    for index, entry in enumerate(entries):
        expected_leaf = INTERFACE_LEAF_BASE + index
        if entry["leaf"] != expected_leaf:
            raise ReferenceProfileError(
                f"interface_responses[{index}] must be leaf 0x{expected_leaf:08x} exactly once in order")
        if entry["subleaf"] != 0:
            raise ReferenceProfileError("only explicitly captured interface subleaf zero is supported")
    _validate_topology(model, capture, payload["topology"])


def _refuse_v1(bundle):
    """Name the way out of a v1 bundle instead of a bare schema error."""
    version = bundle.get("schema_version") if isinstance(bundle, dict) else None
    if type(version) is int and version == 1:
        raise ReferenceProfileError(
            "schema_version 1 bundle refused: v1 does not sign the LP topology; "
            "add payload.topology and sign the payload again as v2")


def build_signed_bundle(payload, key, key_id):
    """Validate and authenticate a complete payload without file output."""
    validate_reference_payload(payload)
    bundle = {
        "schema_version": BUNDLE_SCHEMA_VERSION,
        "payload": copy.deepcopy(payload),
        "authentication": {
            "algorithm": "HMAC-SHA256",
            "key_id": key_id,
            "mac": _payload_mac(payload, key),
        },
    }
    _check_schema(bundle, REFERENCE_SCHEMA, REFERENCE_SCHEMA)
    return bundle


def verify_reference_bundle(bundle, key, expected_key_id=None):
    """Return the validated payload only after its HMAC has been verified."""
    _refuse_v1(bundle)
    _check_schema(bundle, REFERENCE_SCHEMA, REFERENCE_SCHEMA)
    authentication = bundle["authentication"]
    if expected_key_id is not None and authentication["key_id"] != expected_key_id:
        raise ReferenceProfileError("reference key identifier does not match the provisioned signer")
    expected = _payload_mac(bundle["payload"], key)
    if not hmac.compare_digest(authentication["mac"], expected):
        raise ReferenceProfileError("reference bundle authentication failed")
    payload = copy.deepcopy(bundle["payload"])
    validate_reference_payload(payload)
    return payload


def load_reference_key(path):
    """Read one explicitly provisioned 32-byte hexadecimal key, never print it."""
    try:
        text = Path(path).read_text(encoding="ascii").strip()
        raw = bytes.fromhex(text)
    except (OSError, UnicodeError, ValueError):
        raise ReferenceProfileError("reference key file must contain exactly 32 bytes as hex") from None
    if len(text) != 64 or len(raw) != 32:
        raise ReferenceProfileError("reference key file must contain exactly 32 bytes as hex")
    return raw


def verify_reference_file(path, key, expected_key_id=None):
    try:
        bundle = read_utf8_json(path, error=ReferenceProfileError)
    except ValueError as exc:
        raise ReferenceProfileError(str(exc)) from None
    return verify_reference_bundle(bundle, key, expected_key_id)


def make_lab_payload():
    """Return a synthetic public fixture; this is not a hardware capture."""
    model = {
        "profile_id": "lab-reference-vmx-v1",
        "sensitivity": "synthetic-public",
        "vendor_id": b"GenuineIntel".hex(),
        "signature": 0x000306A0,
        "microcode_revision": 0x22,
        "backend": "vmx",
        "firmware_sha256": "00" * 32,
    }
    capture = {
        "leaf0": {"eax": 1, "ebx": 0x756E6547, "ecx": 0x6C65746E, "edx": 0x49656E69},
        "leaf1": {"eax": model["signature"], "ebx": 0, "ecx": 0, "edx": 0},
    }
    responses = []
    for index in range(INTERFACE_LEAF_COUNT):
        responses.append({
            "leaf": INTERFACE_LEAF_BASE + index,
            "subleaf": 0,
            "result": {
                "eax": 0x11000000 + index,
                "ebx": 0x22000000 + index,
                "ecx": 0x33000000 + index,
                "edx": 0x44000000 + index,
            },
        })
    # Four LPs; Fn8000_0008_ECX is reserved on this vendor and not
    # interpreted for VMX.
    topology = {"logical_processor_count": 4, "address_leaf_ecx": 0}
    return {"model": model, "capture": capture, "interface_responses": responses,
            "topology": topology}


def _write_new_json(path, payload, force):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    mode = "w" if force else "x"
    with path.open(mode, encoding="utf-8", newline="\n") as stream:
        stream.write(json_text(payload))


def main(argv=None):
    configure_console()
    parser = argparse.ArgumentParser(description="Sign and verify CPU reference bundles; never queries hardware.")
    commands = parser.add_subparsers(dest="command", required=True)
    for command in ("sign", "verify"):
        child = commands.add_parser(command)
        child.add_argument("json_path", help="unsigned payload for sign, authenticated bundle for verify")
        child.add_argument("--key-file", required=True, help="provisioned 32-byte hex key, outside Git")
        child.add_argument("--key-id", default=None, help="required signer identifier on verify")
    sign_parser = commands.choices["sign"]
    sign_parser.add_argument("--output", required=True)
    sign_parser.add_argument("--force", action="store_true", help="explicitly replace the output bundle")
    args = parser.parse_args(argv)
    try:
        key = load_reference_key(args.key_file)
        if args.command == "verify":
            payload = verify_reference_file(args.json_path, key, args.key_id)
        else:
            payload = read_utf8_json(args.json_path, error=ReferenceProfileError)
            if not args.key_id:
                raise ReferenceProfileError("sign requires --key-id")
            bundle = build_signed_bundle(payload, key, args.key_id)
            if verify_reference_bundle(bundle, key, args.key_id) != payload:
                raise ReferenceProfileError("signed bundle verification mismatch")
            _write_new_json(args.output, bundle, args.force)
    except (ReferenceProfileError, ProfileError, OSError) as exc:
        print(f"[FAIL] {exc}", file=sys.stderr)
        return 2
    print("[PASS] authenticated CPU reference v2: 256 interface leaves, LP topology, "
          "model binding and native-capture gate")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
