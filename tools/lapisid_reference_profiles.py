#!/usr/bin/env python3
"""Validate HMAC-authenticated CPU reference bundles using only stdlib and the project JSON reader.

No processor query or measurement is performed. Keys are read from explicitly
provisioned files outside Git. A valid MAC does not prove that the source data
is a native capture; model and capture-state checks remain mandatory.

Bundle format v2 also signs the reference platform's LP topology; v1 bundles
are refused, with no downgrade path (docs/16 section 1). The one use of a v1
bundle is migrate-v1: its MAC is verified under the v1 domain before its
payload is used, and the result is a new v2 bundle with the topology added.
"""

import sys

if __name__ == "__main__":
    def _interrupted(kind, value, trace, previous=sys.excepthook):
        """Ctrl+C that escapes main, while the tool loads or parses its
        arguments, during main's own [FAIL] line or once its last line is
        printed, as one [FAIL] line and exit 2, not as a traceback whose
        frames name the folders of the tool and of Python (docs/18 section
        26, WR22). Once lapisid_files is loaded, the line carries the notes
        of the chain, so an interrupt in main's handler keeps the leftovers
        of the failure it reports (fix review FX-T-6). A stdout whose flush
        fails while it has a file descriptor (its reader gone) is pointed
        at the null device, so that the exit does not try again; when that
        cannot be done, because the stream has no descriptor or a second
        Ctrl+C stops the redirect, sys.stdout becomes None, which the exit
        skips. A None stdout is left alone (FX-C-2, FX-T-3, writer review
        WZ-C-1, WZ-C-2). A second Ctrl+C in one of the three guarded steps
        still ends in exit 2: in the flush or its redirect, with the line;
        while the notes are read, with the plain line; while the line is
        printed, perhaps with none (FX-C-3, FY-C-2, FY-C-3). One that stops
        the flush itself leaves the buffered output to Python's exit, which
        writes it, or ends in exit 120 if the reader is gone by then. One as
        the hook starts, or as SystemExit is made, can still end in Python's
        "Error in sys.excepthook" (docs/18 section 26.7)."""
        if not issubclass(kind, KeyboardInterrupt):
            return previous(kind, value, trace)
        try:
            if sys.stdout is not None:
                sys.stdout.flush()  # the [FAIL] line comes last
        except Exception:
            try:
                import os
                stdout = sys.stdout.fileno()  # first: a stream without one opens nothing
                os.dup2(os.open(os.devnull, os.O_WRONLY), stdout)
            except BaseException:
                sys.stdout = None  # not redirected: Python's exit must not flush it again
        except BaseException:
            pass  # a second Ctrl+C: the [FAIL] line still comes
        line = "[FAIL] interrupted"
        try:
            files = sys.modules.get("lapisid_files")
            if files is not None:
                line = files.fail_line("interrupted", value)
        except BaseException:
            pass  # a second Ctrl+C while the notes are read: the plain line
        try:
            print(line, file=sys.stderr)
        except BaseException:
            pass
        raise SystemExit(2)

    sys.excepthook = _interrupted

import argparse
import copy
import hashlib
import hmac
import json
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
from lapisid_files import (FORCE_HINT, describe, fail_line, interrupted_line, print_fail, read_hex_key,
                           write_new_file)

REFERENCE_SCHEMA_PATH = Path(__file__).resolve().parent.parent / "schemas" / "cpu-reference.schema.json"
REFERENCE_SCHEMA = read_utf8_json(REFERENCE_SCHEMA_PATH)
INTERFACE_LEAF_BASE = 0x40000000
INTERFACE_LEAF_COUNT = 256
# Format v2 signs the reference platform's LP topology (docs/18 §12). The
# domain names the version, so no v1 MAC verifies as v2.
BUNDLE_SCHEMA_VERSION = 2
AUTH_DOMAIN = b"LAPISID-CPU-REFERENCE-V2\x00"
# Format v1, read only by migrate_v1_bundle to authenticate a payload before
# it is signed again as v2; nothing accepts a v1 bundle as a reference.
V1_BUNDLE_SCHEMA_VERSION = 1
V1_AUTH_DOMAIN = b"LAPISID-CPU-REFERENCE-V1\x00"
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
            "migrate it with migrate-v1, which verifies the v1 MAC before it signs "
            "the payload and its topology as v2")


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


def migrate_v1_bundle(bundle, key, key_id, topology):
    """Authenticate a format v1 bundle, then sign its payload as v2 with topology.

    The v1 MAC (v1 domain, same canonical form) is checked before anything of
    the payload is used, so the migrated data is exactly what the key holder
    signed as v1. The v2 bundle is validated in full, the topology rules
    included, and verified before it is returned. This is not a downgrade
    path: verify_reference_bundle still refuses every v1 bundle.
    """
    if (not isinstance(bundle, dict)
            or set(bundle) != {"schema_version", "payload", "authentication"}
            or type(bundle["schema_version"]) is not int
            or bundle["schema_version"] != V1_BUNDLE_SCHEMA_VERSION):
        raise ReferenceProfileError("migrate-v1 needs a schema_version 1 bundle")
    authentication = bundle["authentication"]
    if (not isinstance(authentication, dict)
            or set(authentication) != {"algorithm", "key_id", "mac"}
            or authentication["algorithm"] != "HMAC-SHA256"
            or type(authentication["key_id"]) is not str
            or type(authentication["mac"]) is not str
            or len(authentication["mac"]) != 64
            or any(char not in "0123456789abcdef" for char in authentication["mac"])):
        raise ReferenceProfileError("v1 bundle authentication block is malformed")
    if authentication["key_id"] != key_id:
        raise ReferenceProfileError("reference key identifier does not match the provisioned signer")
    payload = bundle["payload"]
    if not isinstance(payload, dict) or "topology" in payload:
        raise ReferenceProfileError("v1 bundle payload must be an object without topology")
    try:
        canonical = _canonical_payload(payload)
    except (RecursionError, ValueError, TypeError):
        # Not yet authenticated: nesting the encoder cannot follow, or a value no JSON
        # document holds. Refused, not a traceback.
        raise ReferenceProfileError("v1 bundle payload cannot be canonicalized") from None
    expected = hmac.new(key, V1_AUTH_DOMAIN + canonical, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(authentication["mac"], expected):
        raise ReferenceProfileError("v1 bundle authentication failed")
    migrated = copy.deepcopy(payload)
    migrated["topology"] = copy.deepcopy(topology)
    result = build_signed_bundle(migrated, key, key_id)
    if verify_reference_bundle(result, key, key_id) != migrated:
        raise ReferenceProfileError("signed bundle verification mismatch")
    return result


def load_reference_key(path):
    """Read one explicitly provisioned 32-byte hexadecimal key, never print it.

    The file holds exactly 64 hex digits, with ASCII whitespace around them
    and optionally after a UTF-8 byte order mark, which Windows PowerShell
    5.1 writes with -Encoding utf8; at most lapisid_files.KEY_FILE_MAX bytes
    are read (lapisid_files.read_hex_key). A file that cannot be read is
    reported as such, and no error message carries the file's content or
    its path.
    """
    return read_hex_key(path, ReferenceProfileError, "reference key file")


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


def _write_new_json(path, payload, force, hint=FORCE_HINT):
    """Write the bundle complete or not at all (lapisid_files.write_new_file,
    docs/18 section 26): never a partial bundle, and without force never
    over an existing file. hint ends the already-exists refusal."""
    write_new_file(path, json_text(payload).encode("utf-8"), ReferenceProfileError, force, hint=hint)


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
    sign_parser.add_argument("--force", action="store_true",
                             help="replace the output bundle with a new file; a symbolic or hard link to it "
                             "is replaced, not written through; on POSIX the new file takes the old "
                             "mode and a read-only bundle is replaced too (Windows refuses it)")
    migrate_parser = commands.add_parser(
        "migrate-v1", help="verify a v1 bundle's MAC, add the LP topology, sign as v2 to a new file")
    migrate_parser.add_argument("json_path", help="authenticated format v1 bundle")
    migrate_parser.add_argument("--key-file", required=True, help="provisioned 32-byte hex key, outside Git")
    migrate_parser.add_argument("--key-id", required=True, help="the v1 bundle's signer identifier")
    migrate_parser.add_argument("--logical-processor-count", required=True, type=int,
                                help="LPs of the reference platform, 1..4096")
    migrate_parser.add_argument("--address-leaf-ecx", required=True, type=lambda text: int(text, 0),
                                help="the reference platform's CPUID Fn8000_0008_ECX, e.g. 0x400f")
    migrate_parser.add_argument("--output", required=True, help="new v2 bundle; never replaced")
    args = parser.parse_args(argv)
    try:
        key = load_reference_key(args.key_file)
        if args.command == "verify":
            payload = verify_reference_file(args.json_path, key, args.key_id)
        elif args.command == "migrate-v1":
            bundle = read_utf8_json(args.json_path, error=ReferenceProfileError)
            topology = {"logical_processor_count": args.logical_processor_count,
                        "address_leaf_ecx": args.address_leaf_ecx}
            migrated = migrate_v1_bundle(bundle, key, args.key_id, topology)
            _write_new_json(args.output, migrated, False, hint="")
            print("[PASS] migrated CPU reference v1 to v2: v1 MAC verified, LP topology added, "
                  "v2 signed and verified; the v1 bundle is unchanged")
            return 0
        else:
            payload = read_utf8_json(args.json_path, error=ReferenceProfileError)
            if not args.key_id:
                raise ReferenceProfileError("sign requires --key-id")
            bundle = build_signed_bundle(payload, key, args.key_id)
            if verify_reference_bundle(bundle, key, args.key_id) != payload:
                raise ReferenceProfileError("signed bundle verification mismatch")
            _write_new_json(args.output, bundle, args.force)
    except (ReferenceProfileError, ProfileError, OSError) as exc:
        print_fail(fail_line(describe(exc), exc))
        return 2
    except KeyboardInterrupt as exc:
        # Ctrl+C: a [FAIL] line that names any leftover, not a traceback
        # that names folders (re-review RW-1); one outside this try ends
        # in _interrupted's line.
        print_fail(interrupted_line(exc, args.command in ("sign", "migrate-v1")))
        return 2
    print("[PASS] authenticated CPU reference v2: 256 interface leaves, LP topology, "
          "model binding and native-capture gate")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
