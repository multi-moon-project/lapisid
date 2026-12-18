#!/usr/bin/env python3
"""Sign and verify HMAC-authenticated platform records using only stdlib and the project JSON reader.

A platform record is the owner's signed description of the lab platform
(docs/18 R2, R13 and section 24): the firmware identity, the Signatures of the
tables the XSDT names, the _CRS windows of each root bridge, the PNP0C02
resources, the non-RAM ranges of the memory map and of the GCD map, the PCI
inventory without serials, the hot-plug ports and USB4/Thunderbolt hosts the
owner allows, and the rule (g) x2APIC validation. This tool queries no
hardware and reads no lab-output path by itself: the owner collects a real
record, which is host-private, and signs it locally with a key outside Git.

HMAC is symmetric: whoever can read the key can sign any record. A verified
MAC says that the key holder signed the payload, and nothing about how the
runtime receives a record (docs/18 section 24, Q15). C judges two parts of a
record (src/firmware/platform_record/platform_record.h); this tool checks the
whole format.

firmware.firmware_sha256 is the SMBIOS type 0 digest of docs/16 section 1:
SHA-256 over b"LAPISID-FIRMWARE-SMBIOS0-V1\x00" and the Vendor, BIOS Version
and BIOS Release Date strings, each followed by one NUL, the value
tools/lapisid_lab_reference.py computes for the CPU reference v2 of the same
firmware.
"""

from __future__ import annotations

import argparse
import copy
import errno
import hashlib
import hmac
import json
import os
import re
import stat
import sys
import time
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

RECORD_SCHEMA_PATH = Path(__file__).resolve().parent.parent / "schemas" / "platform-record.schema.json"
RECORD_SCHEMA = read_utf8_json(RECORD_SCHEMA_PATH)
BUNDLE_SCHEMA_VERSION = 1
# The domains name the record kind and its version. They differ from the CPU
# reference's b"LAPISID-CPU-REFERENCE-V2\x00" from byte 8 on, so no MAC
# verifies across bundle kinds (docs/18 section 24, Q13).
AUTH_DOMAIN = b"LAPISID-PLATFORM-RECORD-V1\x00"
CONFIG_DOMAIN = b"LAPISID-PLATFORM-CONFIG-V1\x00"
# LAPISID_ACPI_TABLE_MAX in src/firmware/acpi/acpi_tables.h, which
# LAPISID_PLATFORM_RECORD_XSDT_MAX equals.
XSDT_MAX = 256
# LAPISID_LP_MAX_COUNT in src/vmm/core/lp_state.h.
LP_MAX_COUNT = 4096
# Every address and size up to 2^52 is exact in an IEEE-754 double.
ADDRESS_LIMIT = 1 << 52
IO_LIMIT = 0x10000
PAGE_SIZE = 0x1000
# The public test key (bytes 00h..1Fh, tests/fixtures/cpu-reference-signing.lab.hex)
# and the synthetic fixture's key id. Neither signs a host-private record.
PUBLIC_TEST_KEY = bytes(range(32))
FIXTURE_KEY_ID = "lab-platform-signer-v1"
# The payload members the configuration digest covers. record_id,
# sensitivity and x2apic_validation are outside it.
CONFIG_KEYS = ("firmware", "acpi", "root_bridges", "pnp0c02", "non_ram",
               "pci_functions", "hotplug_ports", "tunnel_hosts")
# What a rule (g) attestation stands for: the configuration the digest
# covers and the CPU the validation ran on (docs/18 section 24, Q18 and
# Q21). lapisid_vmcb_check_launch compares only the acpi part with the
# evidence, and format v1 binds no CPU. A host-private record carries no
# attestation until C compares every part, so that a changed platform cannot
# inherit one; the commit that lands the last comparison updates
# C_COMPARED_PARTS.
ATTESTED_PARTS = frozenset(CONFIG_KEYS) | {"cpu"}
C_COMPARED_PARTS = frozenset({"acpi"})
# The IOMMU descriptions the step-10 denylist refuses (acpi_tables.c
# iommu_signatures). Rule (g) is the validation of x2APIC mode without one.
IOMMU_SIGNATURES = frozenset({"IVRS", "DMAR", "IORT", "RIMT", "IOVT", "VIOT"})
# No checksum, and the XSDT names neither: the FADT names the FACS and the
# FPDT the S3PT (acpi_tables.c headerless_signatures, docs/18 J16).
HEADERLESS_SIGNATURES = frozenset({"FACS", "S3PT"})
# Every 4-character ACPI_SIG_* value that ACPICA a918446f defines without
# ACPI_UNDEFINED_TABLES: source/include/actbl.h, actbl1.h, actbl2.h and
# actbl3.h, the commit acpi_tables.h cites. 91 values; "RSD PTR " and "PCC"
# are not 4 characters, and ATKG, GSCI and IEIT are defined only under
# ACPI_UNDEFINED_TABLES.
ACPICA_SIGNATURES = frozenset({
    # actbl.h
    "DSDT", "FACP", "FACS", "OSDT", "PSDT", "RSDT", "XSDT", "SSDT",
    # actbl1.h
    "AEST", "ASF!", "ASPT", "BERT", "BGRT", "BOOT", "CEDT", "CPEP", "CSRT",
    "DBG2", "DBGP", "DMAR", "DRTM", "DTPR", "ECDT", "EINJ", "ERST", "FPDT",
    "GTDT", "HEST", "HMAT", "HPET", "IBFT", "MSCT", "S3PT", "MATR", "MSDM",
    # actbl2.h (MSDM again)
    "AGDI", "APMT", "BDAT", "CCEL", "CDAT", "ERDT", "IORT", "IOVT", "IVRS",
    "KEYP", "LPIT", "APIC", "MCFG", "MCHI", "MISC", "MPAM", "MPST", "MRRM",
    "NFIT", "NHLT", "PCCT", "PDTT", "PHAT", "PMTT", "PPTT", "PRMT", "RASF",
    "RAS2", "RGRT", "RHCT", "RIMT", "SBST", "SDEI", "SDEV", "SVKL", "SWFT",
    "TDEL", "UBRT",
    # actbl3.h
    "SLIC", "SLIT", "SPCR", "SPMI", "SRAT", "STAO", "TCPA", "TPM2", "UEFI",
    "VIOT", "WAET", "WDAT", "WDDT", "WDRT", "WPBT", "WSMT", "XENV", "XXXX",
})
# The ACPICA names an XSDT entry carries. Left out: the root tables RSDT and
# XSDT, which the RSDP names; the DSDT, which the FADT names; XXXX, iASL's
# intermediate header; CDAT, which a CXL device reports through its DOE
# mailbox and which has no ACPI header (actbl1.h ACPI_TABLE_CDAT begins with
# Length; utcksum.c: "CDAT is not in the RSDT/XSDT"); and the FACS and the
# S3PT, which are refused outright. A Signature outside this set is signed
# only when the signer names it with --accept-unknown-signature after judging
# the table (docs/18 section 24).
XSDT_KNOWN_SIGNATURES = (ACPICA_SIGNATURES - {"DSDT", "RSDT", "XSDT", "XXXX", "CDAT"}
                         - HEADERLESS_SIGNATURES)
# UEFI memory types that hold no RAM: Reserved 0, Unusable 8, ACPIMemoryNVS
# 10, MemoryMappedIO 11, MemoryMappedIOPortSpace 12, PalCode 13, Persistent
# 14 and Unaccepted 15 (src/vmm/svm/npt_sources.h).
NON_RAM_TYPES = frozenset({0, 8, 10, 11, 12, 13, 14, 15})
# EFI_GCD_MEMORY_TYPE Reserved 1, MemoryMappedIo 3, Persistent 4 and
# Unaccepted 6 (EDK2 MdePkg/Include/Pi/PiDxeCis.h).
GCD_TYPES = frozenset({1, 3, 4, 6})
# PCI Header Type bits 6:0: 0 endpoint, 1 PCI-to-PCI bridge, 2 CardBus
# bridge; bit 7 is the multi-function flag.
HEADER_LAYOUTS = frozenset({0, 1, 2})
HEADER_LAYOUT_MASK = 0x7F
BRIDGE_LAYOUT = 1
# Windows refuses to rename or delete a file that another process holds open
# without FILE_SHARE_DELETE (a backup, indexer or antivirus reader); such a
# hold usually ends within a second, so both are retried that long, as in
# tools/lapisid_lab_reference.py.
FILE_RETRIES = 10
FILE_RETRY_PAUSE = 0.1
# os.link fails with one of these where the filesystem has no hard links:
# EPERM on FAT and exFAT (link(2)), ENOTSUP or EOPNOTSUPP on some network
# and FUSE filesystems. EEXIST, an existing output, is not among them.
NO_LINK_ERRNOS = frozenset({errno.EPERM, errno.ENOTSUP, errno.EOPNOTSUPP})
KEY_TEXT = re.compile(rb"[0-9A-Fa-f]{64}")
UTF8_BOM = b"\xef\xbb\xbf"


class PlatformRecordError(ValueError):
    """The record is not a valid platform record."""


def _check_schema(value, schema, root):
    errors = _validate_types(value, schema, root=root)
    if errors:
        raise PlatformRecordError("; ".join(errors))


def canonical_payload(payload):
    return json.dumps(payload, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True).encode("ascii")


def payload_mac(payload, key):
    return hmac.new(key, AUTH_DOMAIN + canonical_payload(payload), hashlib.sha256).hexdigest()


def configuration_digest(payload):
    """SHA-256 over CONFIG_DOMAIN and the canonical CONFIG_KEYS members, as lowercase hex.

    A rule (g) attestation names its configuration by this digest. On a real
    payload the digest is a stable platform fingerprint: keep it out of Git,
    tests and reports.
    """
    configuration = {key: payload[key] for key in CONFIG_KEYS}
    return hashlib.sha256(CONFIG_DOMAIN + canonical_payload(configuration)).hexdigest()


def _require_int(value, low, high, path):
    # The schema's minimum and maximum are documentation: _validate_types
    # ignores them. type() also refuses bool.
    if type(value) is not int or not low <= value <= high:
        raise PlatformRecordError(f"{path}: expected an integer {low}..{high}")


def _range_end(entry, limit, path, page_aligned=False):
    _require_int(entry["base"], 0, limit - 1, f"{path}.base")
    _require_int(entry["size"], 1, limit, f"{path}.size")
    end = entry["base"] + entry["size"]
    if end > limit:
        raise PlatformRecordError(f"{path}: base + size exceeds 0x{limit:x}")
    if page_aligned and (entry["base"] % PAGE_SIZE or entry["size"] % PAGE_SIZE):
        raise PlatformRecordError(f"{path}: base and size must be multiples of 4096")
    return end


def _canonical_ranges(entries, limit, path, kind=None, kinds=frozenset(), page_aligned=False):
    """Refuse a list that is not ascending, disjoint and merged; never normalize it.

    With kind, each entry's kind is one of kinds, and adjacent entries are
    allowed when their kinds differ.
    """
    previous_end = None
    previous_kind = None
    for index, entry in enumerate(entries):
        where = f"{path}[{index}]"
        end = _range_end(entry, limit, where, page_aligned)
        current_kind = None
        if kind is not None:
            current_kind = entry[kind]
            # The schema's enum is not type-exact (False == 0); type() is.
            if type(current_kind) is not int or current_kind not in kinds:
                raise PlatformRecordError(f"{where}.{kind}: not a permitted type")
        if previous_end is not None:
            if entry["base"] < previous_end:
                raise PlatformRecordError(f"{where}: entries must be ascending and disjoint")
            if entry["base"] == previous_end and current_kind == previous_kind:
                raise PlatformRecordError(f"{where}: adjacent entries of one kind must be merged")
        previous_end = end
        previous_kind = current_kind


def _disjoint_across(entries, path):
    """Refuse two overlapping ranges among entries taken from several canonical lists."""
    ordered = sorted(entries, key=lambda entry: entry["base"])
    for before, after in zip(ordered, ordered[1:]):
        if after["base"] < before["base"] + before["size"]:
            raise PlatformRecordError(f"{path}: windows of different root bridges overlap")


def _validate_acpi(acpi):
    signatures = acpi["xsdt_signatures"]
    for index, signature in enumerate(signatures):
        if signature in HEADERLESS_SIGNATURES:
            raise PlatformRecordError(
                f"acpi.xsdt_signatures[{index}]: the XSDT names no FACS or S3PT")
    if signatures.count("APIC") != 1:
        raise PlatformRecordError("acpi.xsdt_signatures: the XSDT must name exactly one APIC (MADT)")


def _validate_root_bridges(bridges):
    memory = []
    io = []
    previous = None
    for index, bridge in enumerate(bridges):
        where = f"root_bridges[{index}]"
        _require_int(bridge["segment"], 0, 0xFFFF, f"{where}.segment")
        _require_int(bridge["bus_start"], 0, 0xFF, f"{where}.bus_start")
        _require_int(bridge["bus_end"], bridge["bus_start"], 0xFF, f"{where}.bus_end")
        if previous is not None:
            if (bridge["segment"], bridge["bus_start"]) <= (previous["segment"], previous["bus_start"]):
                raise PlatformRecordError(f"{where}: root bridges must be ascending by segment, then bus_start")
            if bridge["segment"] == previous["segment"] and bridge["bus_start"] <= previous["bus_end"]:
                raise PlatformRecordError(f"{where}: bus ranges of one segment must be disjoint")
        _canonical_ranges(bridge["memory_windows"], ADDRESS_LIMIT, f"{where}.memory_windows")
        _canonical_ranges(bridge["io_windows"], IO_LIMIT, f"{where}.io_windows")
        memory.extend(bridge["memory_windows"])
        io.extend(bridge["io_windows"])
        previous = bridge
    if not memory:
        # R13 'tanpa jendela _CRS': a record without a window describes no
        # place a device may decode.
        raise PlatformRecordError("root_bridges: no memory window in any root bridge")
    _disjoint_across(memory, "root_bridges memory_windows")
    _disjoint_across(io, "root_bridges io_windows")


def _bdf_key(entry, path):
    _require_int(entry["segment"], 0, 0xFFFF, f"{path}.segment")
    _require_int(entry["bus"], 0, 0xFF, f"{path}.bus")
    _require_int(entry["device"], 0, 31, f"{path}.device")
    _require_int(entry["function"], 0, 7, f"{path}.function")
    return (entry["segment"], entry["bus"], entry["device"], entry["function"])


def _validate_pci_functions(functions, bridges):
    """Return the inventory by BDF after checking its order, identity fields and buses."""
    inventory = {}
    previous = None
    for index, function in enumerate(functions):
        where = f"pci_functions[{index}]"
        key = _bdf_key(function, where)
        _require_int(function["vendor_id"], 0x0001, 0xFFFE, f"{where}.vendor_id")
        _require_int(function["device_id"], 0, 0xFFFF, f"{where}.device_id")
        _require_int(function["class_code"], 0, 0xFFFFFF, f"{where}.class_code")
        _require_int(function["revision_id"], 0, 0xFF, f"{where}.revision_id")
        _require_int(function["header_type"], 0, 0xFF, f"{where}.header_type")
        if (function["header_type"] & HEADER_LAYOUT_MASK) not in HEADER_LAYOUTS:
            raise PlatformRecordError(f"{where}.header_type: layout must be 0, 1 or 2")
        if previous is not None and key <= previous:
            raise PlatformRecordError(
                f"{where}: functions must be strictly ascending by segment, bus, device, function")
        if not any(bridge["segment"] == key[0] and bridge["bus_start"] <= key[1] <= bridge["bus_end"]
                   for bridge in bridges):
            raise PlatformRecordError(f"{where}: bus lies outside every root bridge of its segment")
        inventory[key] = function
        previous = key
    return inventory


def _validate_references(references, inventory, path, bridges_only):
    previous = None
    for index, reference in enumerate(references):
        where = f"{path}[{index}]"
        key = _bdf_key(reference, where)
        if previous is not None and key <= previous:
            raise PlatformRecordError(f"{where}: references must be ascending and unique")
        function = inventory.get(key)
        if function is None:
            raise PlatformRecordError(f"{where}: names no pci_functions entry")
        if bridges_only and (function["header_type"] & HEADER_LAYOUT_MASK) != BRIDGE_LAYOUT:
            raise PlatformRecordError(f"{where}: a hot-plug port must be a function with header layout 1")
        previous = key


def _attestation_scope_error(payload):
    """Why payload may carry no rule (g) attestation, or None if it may.

    A host-private record carries none until lapisid_vmcb_check_launch
    compares every part an attestation covers (docs/18 section 24, Q18 and
    Q21). The same rule keeps config-digest from printing the fingerprint of
    a real payload while the digest has no use.
    """
    if payload["sensitivity"] == "host-private" and not ATTESTED_PARTS <= C_COMPARED_PARTS:
        return ("a host-private record carries no attestation until "
                "lapisid_vmcb_check_launch compares every part it covers (docs/18 section 24, Q18 and Q21)")
    return None


def _validate_x2apic_validation(payload, check_attestation):
    validation = payload["x2apic_validation"]
    if validation is None:
        return
    _require_int(validation["logical_processor_count"], 1, LP_MAX_COUNT,
                 "x2apic_validation.logical_processor_count")
    if not check_attestation:
        return
    # The scope comes first: config-digest refuses such a payload, so a
    # digest mismatch would send the owner after a value no command gives.
    scope = _attestation_scope_error(payload)
    if scope is not None:
        raise PlatformRecordError(f"x2apic_validation: {scope}")
    named = sorted(IOMMU_SIGNATURES.intersection(payload["acpi"]["xsdt_signatures"]))
    if named:
        raise PlatformRecordError(
            "x2apic_validation: rule (g) validates x2APIC mode without an IOMMU description, "
            f"and the XSDT names {', '.join(named)}")
    if not hmac.compare_digest(validation["configuration_sha256"], configuration_digest(payload)):
        raise PlatformRecordError(
            "x2apic_validation.configuration_sha256 does not match this payload's configuration digest")


def validate_platform_payload(payload, check_attestation=True):
    """Refuse a malformed, non-canonical or inconsistent platform record payload.

    check_attestation=False skips the rule (g) cross-checks (the IOMMU
    exclusion, the configuration digest and the host-private scope), for
    config-digest on a payload whose attestation is not yet written.
    """
    _check_schema(payload, RECORD_SCHEMA["$defs"]["payload"], RECORD_SCHEMA)
    if payload["sensitivity"] == "host-private" and payload["firmware"]["firmware_sha256"] == "00" * 32:
        raise PlatformRecordError("host-private record requires a firmware digest")
    _validate_acpi(payload["acpi"])
    _validate_root_bridges(payload["root_bridges"])
    _canonical_ranges(payload["pnp0c02"]["memory"], ADDRESS_LIMIT, "pnp0c02.memory")
    _canonical_ranges(payload["pnp0c02"]["io"], IO_LIMIT, "pnp0c02.io")
    _canonical_ranges(payload["non_ram"]["memory_map"], ADDRESS_LIMIT, "non_ram.memory_map",
                      kind="type", kinds=NON_RAM_TYPES, page_aligned=True)
    _canonical_ranges(payload["non_ram"]["gcd"], ADDRESS_LIMIT, "non_ram.gcd",
                      kind="gcd_type", kinds=GCD_TYPES)
    inventory = _validate_pci_functions(payload["pci_functions"], payload["root_bridges"])
    _validate_references(payload["hotplug_ports"], inventory, "hotplug_ports", True)
    _validate_references(payload["tunnel_hosts"], inventory, "tunnel_hosts", False)
    _validate_x2apic_validation(payload, check_attestation)


def unknown_signatures(payload):
    """The XSDT Signatures of a validated payload that ACPICA a918446f defines for no XSDT entry."""
    return sorted(set(payload["acpi"]["xsdt_signatures"]) - XSDT_KNOWN_SIGNATURES)


def _refuse_public_signer(payload, key, key_id):
    if payload["sensitivity"] != "host-private":
        return
    if hmac.compare_digest(key, PUBLIC_TEST_KEY):
        raise PlatformRecordError("host-private record refused under the public test key")
    if key_id == FIXTURE_KEY_ID:
        raise PlatformRecordError(f"host-private record refused under the fixture key id {FIXTURE_KEY_ID}")


def _check_unknown_signatures(payload, accepted):
    unknown = set(unknown_signatures(payload))
    accepted = set(accepted)
    superfluous = sorted(accepted - unknown)
    if superfluous:
        # An acceptance names one judged table; a standing list would accept
        # tables nobody judged.
        raise PlatformRecordError(
            f"--accept-unknown-signature {', '.join(map(repr, superfluous))}: "
            "not an unknown Signature of this payload's XSDT")
    refused = sorted(unknown - accepted)
    if refused:
        raise PlatformRecordError(
            f"XSDT Signature {', '.join(refused)} is not one ACPICA a918446f defines for an XSDT "
            "entry: judge the table first, then name it with --accept-unknown-signature")


def build_signed_record(payload, key, key_id, accept_unknown=()):
    """Validate and authenticate a complete payload without file output."""
    validate_platform_payload(payload)
    _refuse_public_signer(payload, key, key_id)
    _check_unknown_signatures(payload, accept_unknown)
    bundle = {
        "schema_version": BUNDLE_SCHEMA_VERSION,
        "payload": copy.deepcopy(payload),
        "authentication": {
            "algorithm": "HMAC-SHA256",
            "key_id": key_id,
            "mac": payload_mac(payload, key),
        },
    }
    _check_schema(bundle, RECORD_SCHEMA, RECORD_SCHEMA)
    return bundle


def verify_platform_bundle(bundle, key, expected_key_id=None):
    """Return the validated payload only after its HMAC has been verified."""
    _check_schema(bundle, RECORD_SCHEMA, RECORD_SCHEMA)
    authentication = bundle["authentication"]
    if expected_key_id is not None and authentication["key_id"] != expected_key_id:
        raise PlatformRecordError("platform key identifier does not match the provisioned signer")
    if not hmac.compare_digest(authentication["mac"], payload_mac(bundle["payload"], key)):
        raise PlatformRecordError("platform record authentication failed")
    payload = copy.deepcopy(bundle["payload"])
    validate_platform_payload(payload)
    _refuse_public_signer(payload, key, authentication["key_id"])
    return payload


def verify_platform_file(path, key, expected_key_id=None):
    bundle = read_utf8_json(path, error=PlatformRecordError)
    return verify_platform_bundle(bundle, key, expected_key_id)


def load_platform_key(path):
    """Read one explicitly provisioned 32-byte hexadecimal key, never print it.

    The file holds exactly 64 hex digits, with whitespace around them and
    optionally after a UTF-8 byte order mark, which Windows PowerShell 5.1
    writes with -Encoding utf8. No error message carries the file's content.
    """
    try:
        data = Path(path).read_bytes()
    except OSError as exc:
        raise PlatformRecordError(
            f"cannot read the platform key file ({exc.strerror or type(exc).__name__})") from None
    if data.startswith(UTF8_BOM):
        data = data[len(UTF8_BOM):]
    data = data.strip()
    if KEY_TEXT.fullmatch(data) is None:
        raise PlatformRecordError("platform key file must contain exactly 32 bytes as hex")
    return bytes.fromhex(data.decode("ascii"))


def make_lab_payload():
    """Return a synthetic public fixture payload; no value comes from a lab capture."""
    payload = {
        "record_id": "lab-platform-synthetic-v1",
        "sensitivity": "synthetic-public",
        "firmware": {"firmware_sha256": "00" * 32},
        "acpi": {"xsdt_signatures": ["FACP", "APIC", "HPET", "MCFG", "SSDT", "ASF!"]},
        "root_bridges": [{
            "segment": 0,
            "bus_start": 0,
            "bus_end": 255,
            "memory_windows": [
                {"base": 0x000A0000, "size": 0x00020000},
                {"base": 0x80000000, "size": 0x60000000},
            ],
            "io_windows": [
                {"base": 0x0000, "size": 0x0CF8},
                {"base": 0x0D00, "size": 0xF300},
            ],
        }],
        "pnp0c02": {
            "memory": [{"base": 0xE0000000, "size": 0x10000000}],
            "io": [{"base": 0x04D0, "size": 0x0002}],
        },
        "non_ram": {
            "memory_map": [
                {"base": 0x0009F000, "size": 0x00061000, "type": 0},
                {"base": 0xE0000000, "size": 0x10000000, "type": 0},
                {"base": 0xFEC00000, "size": 0x00001000, "type": 11},
                {"base": 0xFEE00000, "size": 0x00001000, "type": 11},
            ],
            "gcd": [
                {"base": 0xE0000000, "size": 0x10000000, "gcd_type": 1},
                {"base": 0xFEC00000, "size": 0x00001000, "gcd_type": 3},
                {"base": 0xFEE00000, "size": 0x00001000, "gcd_type": 3},
            ],
        },
        # Vendor 1234h is no capture's: a host bridge, a root port that the
        # owner allows as hot-plug port, and two endpoints behind it.
        "pci_functions": [
            {"segment": 0, "bus": 0, "device": 0, "function": 0, "vendor_id": 0x1234,
             "device_id": 0x0001, "class_code": 0x060000, "revision_id": 0, "header_type": 0x00},
            {"segment": 0, "bus": 0, "device": 1, "function": 0, "vendor_id": 0x1234,
             "device_id": 0x0002, "class_code": 0x060400, "revision_id": 0, "header_type": 0x01},
            {"segment": 0, "bus": 1, "device": 0, "function": 0, "vendor_id": 0x1234,
             "device_id": 0x0003, "class_code": 0x0C0330, "revision_id": 1, "header_type": 0x00},
            {"segment": 0, "bus": 2, "device": 0, "function": 0, "vendor_id": 0x1234,
             "device_id": 0x0004, "class_code": 0x010802, "revision_id": 2, "header_type": 0x00},
        ],
        "hotplug_ports": [{"segment": 0, "bus": 0, "device": 1, "function": 0}],
        "tunnel_hosts": [],
        "x2apic_validation": None,
    }
    payload["x2apic_validation"] = {
        "validation_id": "lab-x2apic-synthetic-v1",
        "logical_processor_count": 4,
        "configuration_sha256": configuration_digest(payload),
    }
    return payload


def _retry(operation):
    """operation(), retried while Windows reports a sharing violation
    (PermissionError), FILE_RETRIES attempts in all."""
    for attempt in range(1, FILE_RETRIES + 1):
        try:
            return operation()
        except PermissionError:
            if attempt == FILE_RETRIES:
                raise
            time.sleep(FILE_RETRY_PAUSE)


def _discard(path):
    """Remove path if it is there; True once it is gone. Never raises: the
    caller is handling the error that matters."""
    try:
        _retry(lambda: path.unlink(missing_ok=True))
    except OSError:
        return False
    return True


def _note_leftover(exc, leftover, what):
    """Remove leftover; if it is still there afterwards, exc gains a note
    that names it. A name that was never created (open failed) gets no
    note, nor one that the failure made impossible to create."""
    if not _discard(leftover) and os.path.lexists(leftover):
        exc.add_note(f"the {what} {leftover.name} could not be removed; delete it")


def _create_new(path):
    """A binary stream on a new file at path, created only if nothing is
    there (FileExistsError otherwise), with mode 0600 where modes apply
    (POSIX). On Windows the mode only clears the read-only attribute, and
    the file gets the folder's inherited ACL."""
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    try:
        return os.fdopen(descriptor, "wb")
    except BaseException:
        os.close(descriptor)
        raise


def _write_synced(stream, data):
    """data into stream, out of Python's buffer, then to the disk."""
    stream.write(data)
    stream.flush()
    os.fsync(stream.fileno())


def _keep_mode(temp, path):
    """POSIX with --force: os.replace puts a new file in the old bundle's
    place, so the new one first takes the old one's permission bits."""
    try:
        mode = stat.S_IMODE(os.stat(path).st_mode)
    except FileNotFoundError:
        return
    os.chmod(temp, mode)


def _link_new(temp, path, data):
    """POSIX without --force: a hard link refuses an existing path. Where
    the filesystem has no hard links (FAT, exFAT, some network shares; see
    NO_LINK_ERRNOS), data goes to a file created only if path does not
    exist, which is removed again if the write fails. Only a hard stop
    during that write can leave a partial file there."""
    try:
        os.link(temp, path)
    except OSError as exc:
        if exc.errno not in NO_LINK_ERRNOS:
            raise
        stream = _create_new(path)
        try:
            with stream:
                _write_synced(stream, data)
        except BaseException as failure:
            _note_leftover(failure, path, "partial file")
            raise
    os.unlink(temp)


def _publish(temp, path, force, data):
    """Give the complete file temp the name path. With force, os.replace
    swaps the old bundle for the new one in one step. Without it, nothing is
    replaced: os.rename on Windows refuses an existing path (MoveFileExW
    without MOVEFILE_REPLACE_EXISTING), and so does a hard link elsewhere
    (_link_new)."""
    if force:
        if os.name != "nt":
            _keep_mode(temp, path)
        _retry(lambda: os.replace(temp, path))
    elif os.name == "nt":
        _retry(lambda: os.rename(temp, path))
    else:
        _link_new(temp, path, data)


def _check_output(path):
    """Refuse, before anything is written, an output that names no file: an
    empty name (pathlib gives '' and '.' that name), '..', an existing
    folder, and on Windows a name with ':', which would address an NTFS
    stream of another file."""
    if path.name in ("", "..") or (os.name == "nt" and ":" in path.name):
        raise PlatformRecordError("--output must name a file")
    if path.is_dir():
        raise PlatformRecordError(f"{path.name} is a folder; --output must name a file")


def _write_new_json(path, payload, force):
    """Write the bundle complete or not at all.

    The text goes to a new file .lapisid-<128 random bits>.tmp in the
    output's folder, whose name does not grow with the output's. It is
    flushed to the disk, and only then does it take the output's name
    (_publish). On any failure, an interrupt included, the temporary file is
    removed by name, so a failed run leaves the old bundle, or no file, and
    never a partial one. If the removal fails too, the error gains a note
    that names the leftover. A new bundle has mode 0600 where modes apply; a
    replaced one keeps the old bundle's mode there. On Windows either gets
    the folder's inherited ACL, not an ACL set on the old bundle by hand.
    """
    path = Path(path)
    _check_output(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    data = json_text(payload).encode("utf-8")
    temp = path.parent / f".lapisid-{os.urandom(16).hex()}.tmp"
    try:
        with _create_new(temp) as stream:
            _write_synced(stream, data)
        _publish(temp, path, force, data)
    except FileExistsError:
        error = PlatformRecordError(f"{path.name} already exists; nothing was replaced (--force replaces it)")
        _note_leftover(error, temp, "temporary file")
        raise error from None
    except BaseException as exc:
        _note_leftover(exc, temp, "temporary file")
        raise


def _summary(payload):
    validation = payload["x2apic_validation"]
    attested = "none" if validation is None else f"{validation['logical_processor_count']} LPs"
    return (f"{len(payload['acpi']['xsdt_signatures'])} XSDT Signatures, "
            f"{len(payload['pci_functions'])} PCI functions, x2APIC validation: {attested}")


def main(argv=None):
    configure_console()
    parser = argparse.ArgumentParser(description="Sign and verify platform records; never queries hardware.")
    commands = parser.add_subparsers(dest="command", required=True)
    sign_parser = commands.add_parser("sign", help="validate a payload, sign it and write a new bundle")
    sign_parser.add_argument("json_path", help="unsigned payload")
    sign_parser.add_argument("--key-file", required=True, help="provisioned 32-byte hex key, outside Git")
    sign_parser.add_argument("--key-id", default=None, help="the signer's identifier (required)")
    sign_parser.add_argument("--output", required=True)
    sign_parser.add_argument("--force", action="store_true", help="explicitly replace the output bundle")
    sign_parser.add_argument("--accept-unknown-signature", action="append", default=[], metavar="SIG",
                             help="sign although ACPICA a918446f does not define this Signature for an "
                                  "XSDT entry; repeat per Signature, after judging the table")
    verify_parser = commands.add_parser("verify", help="authenticate and validate a bundle")
    verify_parser.add_argument("json_path", help="authenticated bundle")
    verify_parser.add_argument("--key-file", required=True, help="provisioned 32-byte hex key, outside Git")
    verify_parser.add_argument("--key-id", default=None,
                               help="the signer identifier to require; without it any key id verifies, "
                                    "except the fixture's for a host-private record")
    digest_parser = commands.add_parser(
        "config-digest", help="print a payload's configuration digest for its x2APIC validation; needs no key; "
                              "refuses a host-private payload while it may carry no attestation",
        description="Print the configuration digest of a payload, the value its x2apic_validation names. "
                    "Needs no key. A host-private payload is refused while a host-private record may carry "
                    "no attestation (docs/18 section 24, Q21): the digest is a platform fingerprint.")
    digest_parser.add_argument("json_path", help="payload; the form of its x2apic_validation is checked, its "
                                                 "IOMMU exclusion and digest are not; a host-private payload "
                                                 "is refused")
    args = parser.parse_args(argv)
    try:
        if args.command == "config-digest":
            payload = read_utf8_json(args.json_path, error=PlatformRecordError)
            validate_platform_payload(payload, check_attestation=False)
            scope = _attestation_scope_error(payload)
            if scope is not None:
                raise PlatformRecordError(f"config-digest: {scope}; the digest, a platform fingerprint, "
                                          "is not printed")
            print(configuration_digest(payload))
            return 0
        key = load_platform_key(args.key_file)
        if args.command == "verify":
            payload = verify_platform_file(args.json_path, key, args.key_id)
            verdict = "authenticated platform record v1"
        else:
            if not args.key_id:
                raise PlatformRecordError("sign requires --key-id")
            payload = read_utf8_json(args.json_path, error=PlatformRecordError)
            bundle = build_signed_record(payload, key, args.key_id, args.accept_unknown_signature)
            if verify_platform_bundle(bundle, key, args.key_id) != payload:
                raise PlatformRecordError("signed record verification mismatch")
            _write_new_json(args.output, bundle, args.force)
            for signature in sorted(set(args.accept_unknown_signature)):
                print(f"[NOTE] signed XSDT Signature {signature!r}, which ACPICA a918446f does not "
                      "define for an XSDT entry, because --accept-unknown-signature named it")
            verdict = "signed and verified platform record v1"
    except (PlatformRecordError, ProfileError, OSError) as exc:
        notes = getattr(exc, "__notes__", None) or []
        print("[FAIL] " + "; ".join([str(exc), *notes]), file=sys.stderr)
        return 2
    print(f"[PASS] {verdict}: {_summary(payload)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
