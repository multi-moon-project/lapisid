#!/usr/bin/env python3
"""Validate LapisID synthetic profiles. No hardware or identity collection occurs."""

from __future__ import annotations

import argparse
import codecs
import hashlib
import json
import re
import sys
from pathlib import Path

SCHEMA_PATH = Path(__file__).resolve().parent.parent / "schemas" / "identity-profile.schema.json"
PROFILE_REFERENCES = (
    "tpm", "smbios", "cpu", "storage", "usb", "network", "gpu",
)


class ProfileError(ValueError):
    """The profile is syntactically valid JSON but violates project policy."""


_WIDE_UNICODE_BOMS = (codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE,
                      codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)


class _DuplicateJsonKey(Exception):
    """Raised by the reader's object hook only, so that no other error takes its message."""


def read_utf8_json(path, error=ValueError):
    """Shared strict JSON reader for profiles and evidence.

    UTF-8 only. A leading UTF-8 BOM (Windows PowerShell 5.1 ``-Encoding utf8``) is an encoding
    signature (RFC 8259 s8.1) and is ignored. UTF-16/UTF-32 (BOM, or the NUL pattern of a
    BOM-less wide encoding) is refused explicitly. Duplicate object keys at any depth are refused:
    a reviewer must never read one value while the tool evaluates another.
    """
    raw = Path(path).read_bytes()
    # Refusals name the file only: its folder can hold the account name.
    name = Path(path).name
    if raw.startswith(_WIDE_UNICODE_BOMS) or b"\x00" in raw[:4]:
        raise error(f"{name}: UTF-16/UTF-32 file refused (Windows PowerShell 5.1 Out-File/'>' "
                    "default); use the collector -OutputPath file unmodified or re-save as UTF-8")
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        # The offending byte is not echoed: it may belong to an identity value.
        raise error(f"{name}: not valid UTF-8 (byte offset {exc.start})") from None

    def unique_keys(pairs):
        keys = [key for key, _ in pairs]
        if len(keys) != len(set(keys)):
            raise _DuplicateJsonKey
        return dict(pairs)

    try:
        return json.loads(text, object_pairs_hook=unique_keys)
    except _DuplicateJsonKey:
        raise error(f"{name}: duplicate JSON object key; refusing ambiguous input") from None
    except json.JSONDecodeError as exc:
        raise error(f"{name}: invalid JSON ({exc.msg}, line {exc.lineno} column {exc.colno})") from None
    except RecursionError:
        # json's decoder recurses per nesting level; pathological depth is refused, not a traceback.
        raise error(f"{name}: JSON nesting too deep; refusing input") from None
    except ValueError:
        # The decoder's one other ValueError: int() refuses a JSON number with more digits than
        # sys.get_int_max_str_digits() allows (4300 by default). Refused, not a traceback.
        raise error(f"{name}: JSON number too long; refusing input") from None


def json_text(payload):
    """Canonical on-disk form of repository JSON artefacts (indent 2, trailing newline)."""
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def write_json_lf(path, payload):
    """Write JSON as UTF-8 with LF line endings on every platform; create parent directories."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as stream:
        stream.write(json_text(payload))


def configure_console():
    """Never fail after a successful write because a path cannot be encoded on the console."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(errors="backslashreplace")


def _validate_types(node, schema, path="$", errors=None, root=None):
    """Explicitly supports only the schema subset used by this repository."""
    if errors is None:
        errors = []
    if root is None:
        root = schema
    kind = schema.get("type")
    if kind is not None:
        allowed = kind if isinstance(kind, list) else [kind]
        valid_types = {
            "object": dict, "array": list, "null": type(None),
        }
        type_ok = any(
            isinstance(node, bool) if wanted == "boolean"
            else isinstance(node, int) and not isinstance(node, bool) if wanted == "integer"
            else isinstance(node, str) if wanted == "string"
            else isinstance(node, valid_types[wanted]) if wanted in valid_types
            else False
            for wanted in allowed
        )
        if not type_ok:
            errors.append(f"{path}: wrong JSON type")
            return errors
    if "const" in schema and (type(node) is not type(schema["const"]) or node != schema["const"]):
        errors.append(f"{path}: expected constant {schema['const']!r}")
    if "enum" in schema and node not in schema["enum"]:
        errors.append(f"{path}: value is not permitted")
    if isinstance(node, str):
        if len(node) < schema.get("minLength", 0) or len(node) > schema.get("maxLength", 2**31 - 1):
            errors.append(f"{path}: invalid string length")
        if "pattern" in schema and re.fullmatch(schema["pattern"], node) is None:
            errors.append(f"{path}: invalid string format")
    if isinstance(node, dict):
        for key in schema.get("required", []):
            if key not in node:
                errors.append(f"{path}: required property {key!r} missing")
        if schema.get("additionalProperties") is False:
            patterns = schema.get("patternProperties", {})
            for key in node.keys() - schema.get("properties", {}).keys():
                if not any(re.search(pattern, key) for pattern in patterns):
                    errors.append(f"{path}: unknown property {key!r}")
        for key, child in schema.get("properties", {}).items():
            if key in node:
                _descend(node[key], child, f"{path}.{key}", root, errors)
        for pattern, child in schema.get("patternProperties", {}).items():
            for key, value in node.items():
                if re.search(pattern, key):
                    _descend(value, child, f"{path}.{key}", root, errors)
    elif isinstance(node, list):
        if len(node) < schema.get("minItems", 0) or len(node) > schema.get("maxItems", 2**31 - 1):
            errors.append(f"{path}: invalid array size")
        if "items" in schema:
            for index, value in enumerate(node):
                _descend(value, schema["items"], f"{path}[{index}]", root, errors)
    return errors


def _descend(value, schema, path, root, errors):
    if "$ref" in schema:
        ref = schema["$ref"]
        if not ref.startswith("#/$defs/"):
            errors.append(f"{path}: unsupported reference")
            return
        schema = root["$defs"][ref.removeprefix("#/$defs/")]
    _validate_types(value, schema, path, errors, root)


def semantic_errors(profile):
    errors = []
    for module in PROFILE_REFERENCES:
        expected = f"{module}-logical-{profile.get('profile_id', '')}"
        if profile.get(module, {}).get("identity_profile") != expected:
            errors.append(f"{module}: identity_profile must be {expected!r}")

    ek_pem = profile.get("tpm", {}).get("rsa_ek_public_pem", "")
    try:
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.hazmat.primitives.serialization import load_pem_public_key
        key = load_pem_public_key(ek_pem.encode("ascii"))
        if not isinstance(key, rsa.RSAPublicKey) or key.key_size != 2048:
            raise ValueError("TPM EK must be RSA-2048 public-key material")
    except (ValueError, TypeError, UnicodeError) as exc:
        errors.append(f"tpm.rsa_ek_public_pem: invalid public key: {exc}")
    except ImportError:
        errors.append("tpm.rsa_ek_public_pem: cryptography package required for key validation")

    def compound(binding, value):
        return device_instance_marker(binding, value)

    compound_expectations = {}
    for group, name in (("system", "serial"), ("baseboard", "serial"), ("chassis", "serial")):
        binding = profile.get("smbios", {}).get(group, {}).get(name, "")
        if not binding.startswith("LAB-"):
            errors.append(f"smbios.{group}.{name}: synthetic binding must start LAB-")
        compound_expectations[f"smbios.{group}.serial"] = compound(group, binding)
    for device in profile.get("storage", {}).get("devices", []):
        compound_expectations[f"storage.{device.get('binding_id', '')}.serial"] = compound(
            device.get("binding_id", ""), device.get("serial", "")
        )
    for device in profile.get("usb", {}).get("devices", []):
        compound_expectations[f"usb.{device.get('binding_id', '')}.serial"] = compound(
            device.get("binding_id", ""), device.get("serial", "")
        )
    network = profile.get("network", {}).get("adapters", [])
    for adapter in network:
        mac = adapter.get("logical_mac", "")
        raw = bytes.fromhex(mac.replace(":", ""))
        if len(raw) != 6 or raw[0] & 1 or not raw[0] & 2:
            errors.append(f"logical MAC must be unicast and locally administered: {mac}")
    bindings = [d.get("binding_id") for d in profile.get("storage", {}).get("devices", [])]
    bindings += [d.get("binding_id") for d in profile.get("usb", {}).get("devices", [])]
    bindings += [d.get("binding_id") for d in network]
    if len(bindings) != len(set(bindings)):
        errors.append("device binding_id values must be unique")

    views = profile.get("expected_views", {})
    core_pairs = {
        "smbios.uuid": profile.get("smbios", {}).get("uuid"),
        "storage.serial": profile.get("storage", {}).get("devices", [{}])[0].get("serial"),
        "network.mac": profile.get("network", {}).get("adapters", [{}])[0].get("logical_mac"),
        "tpm.ek.rsa_sha256": hashlib.sha256(ek_pem.encode("utf-8")).hexdigest(),
    }
    for path, expected in core_pairs.items():
        if views.get(path) != expected:
            errors.append(f"expected_views.{path}: inconsistent with identity definition")
    for path, expected in compound_expectations.items():
        if views.get(path) != expected:
            errors.append(f"expected_views.{path}: inconsistent derived value")
    if profile.get("smbios", {}).get("uuid") in profile.get("smbios", {}).get("system", {}).get("serial", ""):
        errors.append("UUID must not be duplicated into the system serial")
    serialized = json.dumps(profile)
    if "/private" in serialized or re.search(r"BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY", serialized):
        errors.append("profile repository artifact must not contain private keys")
    return sorted(set(errors))


def validate_profile(profile):
    schema = read_utf8_json(SCHEMA_PATH, ProfileError)
    errors = _validate_types(profile, schema)
    if errors:
        raise ProfileError("\n".join(errors))
    errors = semantic_errors(profile)
    if errors:
        raise ProfileError("\n".join(errors))


def load_profile(path):
    profile = read_utf8_json(path, ProfileError)
    if not isinstance(profile, dict):
        raise ProfileError(f"{Path(path).name}: profile must be a JSON object")
    validate_profile(profile)
    return profile


def device_instance_marker(binding, serial):
    """Synthetic derived-ID comparator marker, not a Windows PnP algorithm."""
    return hashlib.sha256(
        f"lapisid-smbios-v2\0{binding}\0{serial}".encode("utf-8")
    ).hexdigest()[:32].upper()


def format_smbios_uuid(uuid_text):
    """Display bytes for SMBIOS Type 1 field-wise little-endian encoding."""
    raw = bytes.fromhex(uuid_text.replace("-", ""))
    fields = raw[:4][::-1] + raw[4:6][::-1] + raw[6:8][::-1] + raw[8:]
    return fields.hex()


def main():
    configure_console()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("validate",), help="validate a synthetic profile")
    parser.add_argument("path", type=Path)
    args = parser.parse_args()
    try:
        profile = load_profile(args.path)
    except (OSError, UnicodeError, ValueError, ProfileError, KeyError, TypeError, IndexError,
            RecursionError) as exc:
        reason = str(exc) if isinstance(exc, ProfileError) else f"{type(exc).__name__}: {exc}"
        print(f"[FAIL] {args.path}:\n{reason}", file=sys.stderr)
        return 2
    print(f"[PASS] {profile['profile_id']}: synthetic profile schema and policy valid")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
