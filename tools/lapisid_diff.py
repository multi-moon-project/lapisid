#!/usr/bin/env python3
"""Independent fail-closed evidence comparison and synthetic negative controls.

Baseline/active evidence must be produced independently by the collector. A
profile supplies expected values to the checker only; it never substitutes for
an active hardware observation. Synthetic fixtures are labelled as such.
"""

from __future__ import annotations

import argparse
import copy
import datetime
import hashlib
import json
import re
import sys
import uuid
from pathlib import Path

_TOOLS_DIR = Path(__file__).resolve().parent
if str(_TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(_TOOLS_DIR))
from lapisid_files import describe
from lapisid_profiles import (ProfileError, configure_console, device_instance_marker,
                              format_smbios_uuid, load_profile, read_utf8_json, write_json_lf)

SCHEMA = "lapisid.baseline.v1"
REPORT = "lapisid.differential.v1"
STATUSES = ("observed", "unavailable", "unsupported", "error", "absent")
SENSITIVITIES = ("host-private", "synthetic-public")
HOST_PLATFORM = "windows-x64"
COLLECTOR_NAME = "lapisid-read-only-baseline"
# Exactly aa:bb:cc:dd:ee:ff, aa-bb-cc-dd-ee-ff (one separator throughout) or aabbccddeeff.
MAC_FORMS_RE = re.compile(r"[0-9a-f]{2}([:-])[0-9a-f]{2}(?:\1[0-9a-f]{2}){4}|[0-9a-f]{12}")
# DateTime 'o' format in UTC as written by the collector (up to 7 fractional digits, always Z).
COLLECTED_AT_RE = re.compile(r"(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,7}))?Z")
SYNTHETIC_EK_MARKER = "LAB-SYNTHETIC-BASELINE-PUBLIC-KEY-NOT-FOR-CRYPTO"


class EvidenceError(ValueError):
    """Evidence is incomplete, unsafe to compare, or demonstrates a leak."""


def envelope(observations, case_id, mode="baseline", synthetic=True):
    return {
        "schema": SCHEMA, "case_id": case_id, "mode": mode,
        "platform": "synthetic-lab" if synthetic else HOST_PLATFORM,
        "collected_at": "2026-01-01T00:00:00Z", "disposition": "reference",
        "sensitivity": "synthetic-public" if synthetic else "host-private",
        "observations": observations,
    }


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def read_evidence(path, role, require_complete=True):
    """read_json(path, require_complete), whose refusals name the file's
    role first: the two files of a comparison can have one file name in two
    folders, and a refusal names the file, never its folder (re-review
    RW-8). An OSError is named the same way (lapisid_files.describe)."""
    try:
        return read_json(path, require_complete)
    except EvidenceError as exc:
        raise EvidenceError(f"{role}: {exc}") from None
    except OSError as exc:
        raise EvidenceError(f"{role}: {describe(exc)}") from None


def read_profile(path):
    """load_profile(path), whose refusals name the input's role, 'profile',
    first and an OSError the file only (lapisid_files.describe), as
    read_evidence does for the evidence (final review FC-3)."""
    try:
        return load_profile(path)
    except ProfileError as exc:
        raise ProfileError(f"profile: {exc}") from None
    except OSError as exc:
        raise ProfileError(f"profile: {describe(exc)}") from None


def read_json(path, require_complete=True):
    data = read_utf8_json(path, EvidenceError)
    if not isinstance(data, dict):
        raise EvidenceError("evidence must be a JSON object")
    validate_index(data, require_complete)
    return data


def is_empty_evidence(value):
    """Mirror of the collector's Test-EmptyEvidence: 0 and False are real readings.

    Iterative (explicit stack), so deeply nested values cannot raise RecursionError."""
    pending = [value]
    while pending:
        item = pending.pop()
        if item is None:
            continue
        if isinstance(item, str):
            if item.strip():
                return False
        elif isinstance(item, dict):
            pending.extend(item.values())
        elif isinstance(item, list):
            pending.extend(item)
        else:
            return False
    return True


def validate_index(evidence, require_complete=True):
    if evidence.get("schema") != SCHEMA:
        raise EvidenceError("unsupported evidence schema")
    if not isinstance(evidence.get("case_id"), str) or not evidence["case_id"]:
        raise EvidenceError("case_id is required")
    if evidence.get("sensitivity") not in SENSITIVITIES:
        raise EvidenceError("sensitivity must be exactly 'host-private' or 'synthetic-public'")
    if (require_complete and evidence["sensitivity"] == "host-private"
            and evidence.get("collection_complete") is not True):
        raise EvidenceError("host-private evidence is incomplete: collection_complete is not true")
    if not isinstance(evidence.get("observations"), list):
        raise EvidenceError("observations array is required")
    index = {}
    folded = set()
    for item in evidence["observations"]:
        if not isinstance(item, dict):
            raise EvidenceError("observation entries must be objects")
        path = item.get("path")
        if not isinstance(path, str) or not path:
            raise EvidenceError("invalid observation path")
        if not isinstance(item.get("source"), str) or not item["source"]:
            raise EvidenceError(f"{path}: explicit source required")
        if item.get("status") not in STATUSES:
            raise EvidenceError(f"{path}: status must be one of {', '.join(STATUSES)}")
        if path in index:
            raise EvidenceError(f"{path}: duplicate path; use distinct query paths")
        if path.casefold() in folded:
            raise EvidenceError(f"{path}: duplicate path (case-insensitive); use distinct query paths")
        if item["status"] == "observed":
            if is_empty_evidence(item.get("value")):
                raise EvidenceError(f"{path}: observed value missing or empty")
        elif item.get("value") is not None:
            raise EvidenceError(f"{path}: {item['status']} observation must have value null")
        if item.get("relation") == "same_physical" or item.get("physical_fallback"):
            raise EvidenceError(f"{path}: explicit physical leak/fallback flag")
        index[path] = item
        folded.add(path.casefold())
    return index


def evidence_kind(evidence):
    """Honesty classification. Only evidence carrying every host-collector marker is
    'host-collected'; anything else is 'synthetic' or 'unclassified', never hardware proof."""
    collector = evidence.get("collector")
    collector_name = collector.get("name") if isinstance(collector, dict) else None
    observations = evidence.get("observations")
    synthetic_source = any(
        isinstance(item, dict) and str(item.get("source", "")).lower().startswith("synthetic")
        for item in (observations if isinstance(observations, list) else ())
    )
    if (evidence.get("sensitivity") == "host-private" and evidence.get("platform") == HOST_PLATFORM
            and collector_name == COLLECTOR_NAME and not synthetic_source):
        return "host-collected"
    if evidence.get("sensitivity") == "synthetic-public":
        return "synthetic"
    return "unclassified"


def status_counts(evidence):
    counts = {status: 0 for status in STATUSES}
    for item in evidence["observations"]:
        counts[item["status"]] += 1
    return counts


def observation(evidence, path):
    matches = [item for item in evidence["observations"] if item.get("path") == path]
    if len(matches) != 1:
        raise EvidenceError(f"{path}: expected one observation, got {len(matches)}")
    item = matches[0]
    if item["status"] != "observed":
        raise EvidenceError(f"{path}: {item['status']}; not a successful reading")
    value = item.get("value")
    if is_empty_evidence(value):
        raise EvidenceError(f"{path}: no observed value")
    return value


def parse_collected_at(evidence):
    """Sortable key for collected_at. Python 3.9 fromisoformat cannot parse 7 fractional digits."""
    match = COLLECTED_AT_RE.fullmatch(str(evidence.get("collected_at", "")))
    if match is None:
        raise EvidenceError("collected_at must be UTC 'YYYY-MM-DDTHH:MM:SS[.fffffff]Z'")
    year, month, day, hour, minute, second = (int(part) for part in match.groups()[:6])
    try:
        stamp = datetime.datetime(year, month, day, hour, minute, second)
    except ValueError as exc:
        raise EvidenceError("collected_at is not a valid date/time") from exc
    return stamp, int((match.group(7) or "").ljust(7, "0"))


def storage_derived(binding, serial):
    """Synthetic derived-ID fixture marker, not a Windows PnP algorithm."""
    return device_instance_marker(binding, serial)


def storage_bindings(profile):
    """Storage bindings come from the profile (storage.devices[*].binding_id), never from fixture names."""
    return [device["binding_id"] for device in profile["storage"]["devices"]]


def storage_paths(profile):
    return [f"storage.{binding}.serial" for binding in storage_bindings(profile)]


def expected_view(profile, path):
    views = profile["expected_views"]
    if path not in views:
        raise EvidenceError(f"expected_views.{path} missing from profile")
    return views[path]


def ek_public_spki_sha256(value):
    """Canonical EK public identity: SHA-256 of the DER SubjectPublicKeyInfo of an RSA key.
    Accepts a PEM public key (profile; SPKI or PKCS#1) or base64 BCRYPT_RSAKEY_BLOB 'RSA1' (collector)."""
    import base64
    import binascii
    import struct
    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    text = str(value).strip()
    try:
        if text.startswith("-----BEGIN "):
            key = serialization.load_pem_public_key(text.encode("ascii"))
        else:
            raw = base64.b64decode(text, validate=True)
            if len(raw) < 24:
                raise EvidenceError("tpm.ek.rsa_public: BCRYPT blob truncated")
            magic, bits, cb_exp, cb_mod, cb_p1, cb_p2 = struct.unpack_from("<6I", raw)
            if (magic != 0x31415352 or cb_p1 or cb_p2 or not cb_exp or not cb_mod
                    or 24 + cb_exp + cb_mod != len(raw) or (bits + 7) // 8 != cb_mod):
                raise EvidenceError("tpm.ek.rsa_public: not a BCRYPT_RSAPUBLIC_MAGIC blob")
            key = rsa.RSAPublicNumbers(int.from_bytes(raw[24:24 + cb_exp], "big"),
                                       int.from_bytes(raw[24 + cb_exp:], "big")).public_key()
    except EvidenceError:
        raise
    except (ValueError, TypeError, UnicodeError, binascii.Error, UnsupportedAlgorithm) as exc:
        raise EvidenceError("tpm.ek.rsa_public: not an RSA public key (PEM or BCRYPT RSA1 blob)") from exc
    if not isinstance(key, rsa.RSAPublicKey):
        raise EvidenceError("tpm.ek.rsa_public: EK public key must be RSA")
    der = key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return "spki-sha256:" + hashlib.sha256(der).hexdigest()


def rsa_public_blob_b64(public_key):
    """BCRYPT_RSAKEY_BLOB 'RSA1' (public part only), base64: the collector's tpm.ek.rsa_public format."""
    import base64
    import struct
    numbers = public_key.public_numbers()
    exponent = numbers.e.to_bytes((numbers.e.bit_length() + 7) // 8, "big")
    modulus = numbers.n.to_bytes((public_key.key_size + 7) // 8, "big")
    header = struct.pack("<6I", 0x31415352, public_key.key_size, len(exponent), len(modulus), 0, 0)
    return base64.b64encode(header + exponent + modulus).decode("ascii")


def synthetic_ek_values(profile):
    """(physical-baseline, logical) synthetic EK values in collector format. The baseline key is a
    deterministic synthetic variant of the profile key (modulus bit 1 flipped); it is not a usable key."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    logical = serialization.load_pem_public_key(profile["tpm"]["rsa_ek_public_pem"].encode("ascii"))
    numbers = logical.public_numbers()
    physical = rsa.RSAPublicNumbers(numbers.e, numbers.n ^ 0b10).public_key()
    return rsa_public_blob_b64(physical), rsa_public_blob_b64(logical)


def mac_normalize(value):
    """Accept exactly aa:bb:cc:dd:ee:ff, aa-bb-cc-dd-ee-ff (Get-NetAdapter.MacAddress) or
    aabbccddeeff (Get-NetAdapter.PermanentAddress), case-insensitive; return the lowercase colon form.
    Only JSON strings are accepted: a number such as 123456789012 is not a MAC."""
    if not isinstance(value, str):
        raise EvidenceError("invalid MAC syntax")
    text = value.lower()
    if not MAC_FORMS_RE.fullmatch(text):
        raise EvidenceError("invalid MAC syntax")
    digits = text.replace(":", "").replace("-", "")
    return ":".join(digits[i:i + 2] for i in range(0, 12, 2))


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
    validate_index(baseline)
    validate_index(active)
    result = []
    result.append(pair_changed(baseline, active, "wmi.system.uuid", profile["smbios"]["uuid"], lambda value: str(value).lower()))
    raw_uuid = observation(active, "raw.smbios.uuid_le")
    if not isinstance(raw_uuid, str) or not re.fullmatch(r"[0-9a-fA-F]{32}", raw_uuid):
        raise EvidenceError("logical SMBIOS UUID field-order invalid")
    if uuid.UUID(bytes_le=bytes.fromhex(raw_uuid)) != uuid.UUID(profile["smbios"]["uuid"]):
        raise EvidenceError("SMBIOS raw and displayed UUID are inconsistent")
    result.append({"path": "raw.smbios.uuid_le", "byte_order_consistency": "pass"})

    for path in ("wmi.system.serial", "pnp.system.serial"):
        result.append(pair_changed(baseline, active, path, profile["smbios"]["system"]["serial"]))
    for group in ("system", "baseboard", "chassis"):
        path = f"smbios.{group}.serial"
        result.append(pair_changed(baseline, active, path, expected_view(profile, path)))

    result.append(pair_changed(baseline, active, "tpm.ek.rsa_public",
                               profile["tpm"]["rsa_ek_public_pem"], ek_public_spki_sha256))
    # Certificate disposition is a policy, not an observed-value transform.
    cert = validate_index(active).get("tpm.cert.endorsement")
    if cert is None:
        raise EvidenceError("TPM certificate disposition missing")
    if profile["tpm"]["certificate_policy"] == "absent":
        if cert["status"] in ("unsupported", "unavailable", "error"):
            raise EvidenceError(f"tpm.cert.endorsement: {cert['status']}; certificate absence not proven")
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

    for path in storage_paths(profile):
        result.append(pair_changed(baseline, active, path, expected_view(profile, path)))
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
    validate_index(first)
    validate_index(second)
    # Two copies of one collection are not reboot evidence.
    if first["case_id"] == second["case_id"]:
        raise EvidenceError("persistence needs two distinct collections: case_id is identical")
    if parse_collected_at(second) <= parse_collected_at(first):
        raise EvidenceError("persistence: AFTER collected_at must be strictly later than BEFORE")
    result = []
    for path in ("wmi.system.uuid", "wmi.system.serial", "smbios.baseboard.serial",
                 "smbios.chassis.serial", "tpm.ek.rsa_public", "usb.serial",
                 *storage_paths(profile), "nic.active", "nic.permanent"):
        before = observation(first, path)
        after = observation(second, path)
        if canonical(before) != canonical(after):
            raise EvidenceError(f"{path}: logical value changed across reboot")
        result.append({"path": path, "stable": "pass"})
    return result


def synthetic_case(profile, mode="baseline"):
    views = profile["expected_views"]
    ek_physical, ek_logical = synthetic_ek_values(profile)
    before = mode == "baseline"
    phys = lambda logical, alternate: alternate if before else logical
    mac = phys(profile["network"]["adapters"][0]["logical_mac"], "02:10:20:30:40:50")
    storage = {f"storage.{binding}.serial": phys(views[f"storage.{binding}.serial"],
                                                 storage_derived(binding, f"LAB-PHYSICAL-{binding}"))
               for binding in storage_bindings(profile)}
    obs = [
        {"path": "wmi.system.uuid", "value": phys(profile["smbios"]["uuid"], "10000000-2000-4000-8000-000000000001")},
        {"path": "raw.smbios.uuid_le", "value": phys(format_smbios_uuid(profile["smbios"]["uuid"]), format_smbios_uuid("10000000-2000-4000-8000-000000000001"))},
        {"path": "wmi.system.serial", "value": phys(profile["smbios"]["system"]["serial"], "LAB-PHYSICAL-SYSTEM")},
        {"path": "pnp.system.serial", "value": phys(profile["smbios"]["system"]["serial"], "LAB-PHYSICAL-SYSTEM")},
        *[{"path": f"smbios.{group}.serial", "value": phys(views[f"smbios.{group}.serial"], storage_derived(group, "LAB-PHYSICAL-SMBIOS"))} for group in ("system", "baseboard", "chassis")],
        {"path": "tpm.ek.rsa_public", "value": phys(ek_logical, ek_physical)},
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
        *[{"path": path, "value": value} for path, value in storage.items()],
        {"path": "tpm.cert.endorsement", "status": "absent", "value": None},
    ]
    for item in obs:
        item.update(group=item["path"], source="synthetic-fixture", status=item.get("status", "observed"))
    return envelope(obs, f"synthetic-{mode}", mode)


def negative_leak_case(profile):
    """Committed negative-leak fixture: an active case whose nic.permanent row is flagged same_physical."""
    leak = synthetic_case(profile, "active")
    for item in leak["observations"]:
        if item["path"] == "nic.permanent":
            item.update(relation="same_physical", note="Deliberate synthetic leak for negative control")
    return leak


def make_case(mode, profile):
    return synthetic_case(profile, mode)


def negative_controls(profile):
    base = synthetic_case(profile)
    good = synthetic_case(profile, "active")
    check_pair(base, good, profile)
    failures = []
    bindings = storage_bindings(profile)
    first_binding = bindings[0]
    first_storage, last_storage = f"storage.{first_binding}.serial", f"storage.{bindings[-1]}.serial"
    mutations = {
        "uuid-byte-order": ("raw.smbios.uuid_le", lambda item: {**item, "value": item["value"][::-1]}),
        "smbios-serial-leak": ("wmi.system.serial", lambda item: {**item, "value": "LAB-PHYSICAL-SYSTEM"}),
        "storage-leak": (first_storage, lambda item: {**item, "value": storage_derived(first_binding, f"LAB-PHYSICAL-{first_binding}")}),
        "missing-storage": (first_storage, lambda item: {**item, "status": "unsupported", "value": None}),
        "storage-derived-leak": (last_storage, lambda item: {**item, "relation": "same_physical"}),
        "usb-leak": ("usb.serial", lambda item: {**item, "value": "LAB-PHYSICAL-USB"}),
        "explicit-ek-leak": ("tpm.ek.rsa_public", lambda item: {**item, "value": synthetic_ek_values(profile)[0]}),
        "ek-not-a-key": ("tpm.ek.rsa_public", lambda item: {**item, "value": SYNTHETIC_EK_MARKER}),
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
    write_json_lf(path, payload)


def _field(value):
    """Console-safe ASCII rendering of a metadata field (never used for observation values)."""
    if value is None:
        return "-"
    if isinstance(value, str):
        return value.encode("unicode_escape").decode("ascii") or "''"
    return json.dumps(value, sort_keys=True, ensure_ascii=True)


def summary_lines(evidence):
    """Envelope metadata, status counts and one row per observation. Values are never read."""
    collector = evidence.get("collector") if isinstance(evidence.get("collector"), dict) else {}
    lines = [f"{key}: {_field(evidence.get(key))}" for key in
             ("schema", "case_id", "platform", "sensitivity", "collection_complete", "elevated")]
    lines += [f"collector.{key}: {_field(collector.get(key))}" for key in
              ("name", "version", "source_sha256_lf", "powershell", "edition", "switches")]
    lines.append(f"evidence_kind: {evidence_kind(evidence)}")
    counts = status_counts(evidence)
    lines.append("status_counts: " + " ".join(f"{status}={counts[status]}" for status in STATUSES))
    lines.append("status\tpath\tgroup\tsource\tnote")
    for item in evidence["observations"]:
        lines.append("\t".join(_field(item.get(key)) for key in ("status", "path", "group", "source", "note")))
    return lines


def main():
    configure_console()
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for command, help_text in (
        ("baseline", "validate/digest baseline evidence, no objective success verdict"),
        ("summary", "print metadata, status counts and path/status rows; never prints values"),
        ("compare", "compare independently collected baseline and active evidence"),
        ("persistence", "compare active evidence before and after reboot"),
        ("self-test", "run synthetic leak and fail-closed negative controls"),
        ("fixture", "create a synthetic baseline fixture, not host data"),
    ):
        sub = commands.add_parser(command, help=help_text)
        if command in ("baseline", "summary"):
            sub.add_argument("baseline", type=Path)
        elif command in ("compare", "persistence"):
            sub.add_argument("baseline" if command == "compare" else "before", type=Path)
            sub.add_argument("active" if command == "compare" else "after", type=Path)
            sub.add_argument("profile", type=Path)
            sub.add_argument("--allow-fixtures", action="store_true",
                             help="explicitly permit synthetic or unclassified evidence")
        else:
            sub.add_argument("profile", type=Path)
        if command == "fixture":
            sub.add_argument("output", type=Path)
    args = parser.parse_args()
    try:
        if args.command in ("baseline", "summary"):
            evidence = read_evidence(args.baseline, "baseline", require_complete=False)
            incomplete = (evidence["sensitivity"] == "host-private"
                          and evidence.get("collection_complete") is not True)
            if args.command == "summary":
                print("\n".join(summary_lines(evidence)))
            else:
                collector = evidence.get("collector") if isinstance(evidence.get("collector"), dict) else {}
                print(json.dumps({
                    "case_id": evidence["case_id"], "observations": len(evidence["observations"]),
                    "status_counts": status_counts(evidence),
                    "collection_complete": evidence.get("collection_complete"),
                    "elevated": evidence.get("elevated"),
                    "collector_version": collector.get("version"),
                    "evidence_kind": evidence_kind(evidence),
                    "sha256": hashlib.sha256(canonical(evidence).encode()).hexdigest(),
                    "sha256_scope": ("canonical JSON of the whole envelope incl. case_id and collected_at "
                                     "(the collector sets both fresh per run): identifies this file's "
                                     "content, not the host"),
                    "status": "syntax-valid; scope and hardware success not evaluated",
                }, indent=2))
            if incomplete:
                raise EvidenceError("host-private evidence is incomplete: collection_complete is not true")
            if args.command == "summary":
                print("[PASS] summary complete; observation values withheld")
            return 0
        profile = read_profile(args.profile)
        if args.command == "self-test":
            print(json.dumps({"result": "PASS_NEGATIVE_CONTROLS", "detected": negative_controls(profile)}, indent=2))
            return 0
        if args.command == "fixture":
            try:
                write_json(args.output, synthetic_case(profile))
            except OSError as exc:
                raise EvidenceError(f"output: {describe(exc)}") from None
            print(f"Synthetic fixture written to {args.output}; not host-collected evidence")
            return 0
        if args.command == "compare":
            first, second = read_evidence(args.baseline, "baseline"), read_evidence(args.active, "active")
        else:
            first, second = read_evidence(args.before, "before"), read_evidence(args.after, "after")
        kinds = [evidence_kind(evidence) for evidence in (first, second)]
        if not args.allow_fixtures and any(kind != "host-collected" for kind in kinds):
            raise EvidenceError("evidence is synthetic or unclassified (not host-collected); it requires "
                                "--allow-fixtures and is never hardware proof")
        if args.command == "compare":
            result = check_pair(first, second, profile)
            kind = "mediation"
        else:
            result = check_persistence(first, second, profile)
            kind = "persistence"
        if all(item == "host-collected" for item in kinds):
            report_kind = "host-collected-scoped"
        elif all(item == "synthetic" for item in kinds):
            report_kind = "synthetic-only"
        else:
            report_kind = "unclassified-not-hardware-proof"
        print(json.dumps({"schema": REPORT, "test": kind,
                          "evidence_kind": report_kind,
                          "coverage": result,
                          "persistence": "not_tested" if kind == "mediation" else "pass_scoped",
                          "compatibility": "not_tested"}, indent=2))
        return 0
    except (OSError, UnicodeError, ValueError, ProfileError, KeyError, TypeError, IndexError,
            RecursionError) as exc:
        reason = str(exc) if isinstance(exc, (EvidenceError, ProfileError)) else f"{type(exc).__name__}: {exc}"
        print(json.dumps({"result": "FAIL", "reason": reason}, indent=2), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
