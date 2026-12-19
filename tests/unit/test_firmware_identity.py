"""The firmware identity (docs/18 section 27): the C check of
src/firmware/smbios/firmware_identity.c against the frozen Python
reference, smbios_type0_strings and firmware_digest of
tools/lapisid_lab_reference.py (docs/16 section 1).

FirmwareIdentityVectorTests reads the curated rows of
tests/unit/test_native.c, which the native test runs through C, and checks
that Python gives each row's outcome. FirmwareIdentityDifferentialTests
builds tests/unit/firmware_identity_driver.c with clang and runs every
table of up to six bytes over seven symbols, and seeded random tables,
through both. The driver checks each table twice, flush against a guard
page that cannot be read after it and before it, so a read outside the
table fails the test; a positive control shows that the guard catches
such a read. Synthetic tables only; no table is a real firmware's, and
nothing reads the host's SMBIOS.
"""
import ast
import random
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from itertools import product
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import lapisid_lab_reference as lab

NATIVE_TEST = ROOT / "tests/unit/test_native.c"
HEADER = ROOT / "src/firmware/smbios/firmware_identity.h"
SOURCE = ROOT / "src/firmware/smbios/firmware_identity.c"
SHA_SOURCE = ROOT / "src/crypto/sha256/sha256.c"
DRIVER = ROOT / "tests/unit/firmware_identity_driver.c"

ROW = re.compile(r'\{"(\w+)", LAPISID_FIRMWARE_ID_(\w+), (\w+),\s*"([0-9a-f]*)",((?:\s*"[0-9a-f]*")+)\}')
NONE = "LAPISID_FIRMWARE_ID_OFFSET_NONE"

# The C reason of each refusal of the reference's walk. The two refusals
# of the RSMB header (buffer too short, table longer than the buffer) have
# none: C reads an entry point instead, whose checks have no Python
# counterpart.
MESSAGES = {
    "HEADER_TRUNCATED": "SMBIOS: truncated structure header",
    "STRUCTURE_LENGTH": "SMBIOS: structure length out of range",
    "STRINGS_UNTERMINATED": "SMBIOS: structure without its string-set terminator",
    "STRING_EMPTY": "SMBIOS: empty string in a string set",
    "TYPE0_REPEATED": "SMBIOS: more than one type 0 structure",
    "TYPE0_LENGTH": "SMBIOS: type 0 structure too short",
    "TYPE0_STRING_MISSING": "SMBIOS: a type 0 string is missing",
    "TYPE0_STRING_NUMBER": "SMBIOS: a type 0 string number is past the string set",
    "TYPE0_MISSING": "SMBIOS: no type 0 structure",
}
HEADER_MESSAGES = {"SMBIOS: buffer too short", "SMBIOS: table length exceeds the buffer"}
REASONS = ("OK", "INVALID_ARGUMENT", "ANCHOR", "ENTRY_LENGTH", "ENTRY_CHECKSUM", "ENTRY_REVISION",
           "TABLE_ADDRESS", "TABLE_LENGTH", "HEADER_TRUNCATED", "STRUCTURE_LENGTH",
           "STRINGS_UNTERMINATED", "STRING_EMPTY", "TYPE0_REPEATED", "TYPE0_LENGTH",
           "TYPE0_STRING_MISSING", "TYPE0_STRING_NUMBER", "TYPE0_MISSING", "DIGEST")
# Every table of up to six bytes over these symbols: types 0, 1 and 127,
# formatted lengths 3, 4 and 5, NUL, and a string byte.
SYMBOLS = (0x00, 0x01, 0x03, 0x04, 0x05, 0x41, 0x7F)
SEED = 20261217
SEEDED = 20000


def rsmb(table):
    """The table as GetSystemFirmwareTable('RSMB') returns it."""
    return bytes((0, 3, 4, 0)) + len(table).to_bytes(4, "little") + table


def outcome(table):
    try:
        return "OK", lab.firmware_digest(*lab.smbios_type0_strings(rsmb(table)))
    except lab.LabReferenceError as error:
        return "ERR", str(error)


def native_rows():
    text = NATIVE_TEST.read_text(encoding="utf-8")
    start = text.index("static const fwid_vector fwid_vectors[] = {")
    block = text[start:text.index("\n};", start)]
    rows = []
    for name, reason, offset, digest, literals in ROW.findall(block):
        table = bytes.fromhex("".join(re.findall(r'"([0-9a-f]*)"', literals)))
        rows.append((name, reason, offset, digest, table))
    return block, rows


def _text(rng):
    size = rng.choice((1, 1, 2, 3, 5, 8, 13))
    return bytes(rng.choice((rng.randrange(1, 128), rng.randrange(1, 256))) for _ in range(size))


def _structure(rng, kind):
    if kind == 0:
        formatted = rng.choice((0x12, 0x12, 0x18, 0x1A, 0x11, 0x04, 0x13))
    else:
        formatted = rng.choice((4, 5, 8, 0x1B, 0x20, rng.randrange(0, 0x40)))
    count = rng.choice((0, 0, 1, 2, 3, 3, 4, 6))
    strings = [_text(rng) for _ in range(count)]
    if rng.random() < 0.03 and strings:
        strings[rng.randrange(len(strings))] = b""
    body = bytearray(rng.randrange(256) for _ in range(max(formatted, 4)))
    body[0] = kind
    body[1] = formatted
    if kind == 0 and len(body) >= 9:
        for field in (4, 5, 8):
            body[field] = rng.choice((1, 2, 3, 1, 2, 3, count, count + 1, 0, rng.randrange(256)))
    if len(body) > formatted:
        body = body[:formatted] if formatted >= 2 else body[:2]
    return bytes(body) + (b"\x00".join(strings) + b"\x00\x00" if strings else b"\x00\x00")


def seeded_table(rng):
    """A table of structures of the kinds firmware publishes, with type 0
    and 127 usually present, then truncated, extended or changed at a few
    bytes now and then."""
    kinds = [rng.choice((1, 2, 3, 4, 7, 17, 0x80, 0xFE, 126))
             for _ in range(rng.choice((0, 1, 2, 3, 4, 6, 9)))]
    if rng.random() < 0.9:
        kinds.insert(rng.randrange(len(kinds) + 1), 0)
    if rng.random() < 0.1:
        kinds.insert(rng.randrange(len(kinds) + 1), 0)
    if rng.random() < 0.85:
        kinds.insert(rng.randrange(len(kinds) + 1) if rng.random() < 0.2 else len(kinds), 127)
    blob = bytearray(b"".join(_structure(rng, kind) for kind in kinds))
    roll = rng.random()
    if roll < 0.1 and blob:
        del blob[rng.randrange(len(blob)):]
    elif roll < 0.2:
        blob += bytes(rng.randrange(256) for _ in range(rng.randrange(1, 9)))
    elif roll < 0.35 and blob:
        for _ in range(rng.randrange(1, 4)):
            blob[rng.randrange(len(blob))] = rng.choice((0, 0, 1, 4, 0x12, 127, rng.randrange(256)))
    return bytes(blob[:0xFFFF])


def raised_messages(function_names):
    """The messages of every LabReferenceError raised in the named
    functions of the reference, read from its source."""
    tree = ast.parse(Path(lab.__file__).read_text(encoding="utf-8"))
    messages = set()
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name in function_names:
            for inner in ast.walk(node):
                if (isinstance(inner, ast.Raise) and isinstance(inner.exc, ast.Call)
                        and getattr(inner.exc.func, "id", None) == "LabReferenceError"):
                    argument = inner.exc.args[0]
                    if not (isinstance(argument, ast.Constant) and isinstance(argument.value, str)):
                        raise AssertionError(f"{node.name}: a message that is not one string")
                    messages.add(argument.value)
    return messages


class FirmwareIdentityVectorTests(unittest.TestCase):
    """The rows test_firmware_identity_vectors runs through C, judged by
    the Python reference."""

    @classmethod
    def setUpClass(cls):
        cls.block, cls.rows = native_rows()

    def test_rows_parse(self):
        # A row that the pattern does not read fails here, not silently:
        # every brace that opens a row, whatever the space after it, is one
        # the pattern reads, and the rows are as many as C counts.
        self.assertEqual(len(self.rows), len(re.findall(r'\{\s*"', self.block)))
        count = re.search(r"REQUIRE\(FWID_TEST_VECTORS == (\d+)u\);",
                          NATIVE_TEST.read_text(encoding="utf-8"))
        self.assertIsNotNone(count)
        self.assertEqual(len(self.rows), int(count.group(1)))
        names = [row[0] for row in self.rows]
        self.assertEqual(len(set(names)), len(names))
        self.assertEqual(names[0], "ok")
        self.assertEqual(names[5], "ok_fields_reordered")
        self.assertIn("#define FWID_TEST_VECTORS", NATIVE_TEST.read_text(encoding="utf-8"))

    def test_rows_cover_every_walk_reason(self):
        reasons = [row[1] for row in self.rows]
        self.assertEqual(set(reasons) - {"OK"}, set(MESSAGES))
        self.assertEqual(reasons.count("OK"), 16)
        self.assertEqual(len(reasons) - reasons.count("OK"), 29)

    def test_python_gives_every_row_its_outcome(self):
        for name, reason, offset, digest, table in self.rows:
            with self.subTest(name=name):
                self.assertLessEqual(len(table), 1024)
                if reason == "OK":
                    self.assertEqual(offset, NONE)
                    self.assertEqual(outcome(table), ("OK", digest))
                else:
                    self.assertEqual(digest, "")
                    self.assertEqual(outcome(table), ("ERR", MESSAGES[reason]))

    def test_ok_row_is_the_lab_reference_tests_firmware(self):
        # The launch fixture's digest (test_vmcb_check_launch_firmware) is
        # the one test_lab_reference.py's BIOS strings give.
        self.assertEqual(self.rows[0][3], lab.firmware_digest(
            b"Synthetic Firmware Vendor", b"SYN.9.87", b"03/04/2026"))

    def test_every_python_refusal_has_a_c_reason(self):
        messages = raised_messages({"smbios_type0_strings", "_smbios_string"})
        self.assertEqual(messages - HEADER_MESSAGES, set(MESSAGES.values()))
        self.assertTrue(HEADER_MESSAGES <= messages)

    def test_reason_names_and_values_match_c(self):
        text = HEADER.read_text(encoding="utf-8")
        found = re.findall(r"LAPISID_FIRMWARE_ID_(\w+) = (\d+)", text)
        self.assertEqual([name for name, _ in found], list(REASONS))
        self.assertEqual([int(value) for _, value in found], list(range(len(REASONS))))

    def test_constants_match_c(self):
        source = SOURCE.read_text(encoding="utf-8")
        domain = re.search(r'static const uint8_t domain\[\] = "([^"]*)";', source).group(1)
        self.assertEqual(domain.encode("ascii") + b"\x00", lab.FIRMWARE_DOMAIN)
        self.assertEqual(len(lab.FIRMWARE_DOMAIN), 28)
        minimum = re.search(r"#define LAPISID_SMBIOS_TYPE0_MIN_LENGTH 0x([0-9a-f]+)u",
                            HEADER.read_text(encoding="utf-8")).group(1)
        self.assertEqual(int(minimum, 16), lab.SMBIOS_TYPE0_MIN_LENGTH)
        fields = re.search(r"type0_fields\[TYPE0_FIELD_COUNT\] = \{([^}]*)\};", source).group(1)
        tree = ast.parse(Path(lab.__file__).read_text(encoding="utf-8"))
        function = next(node for node in tree.body
                        if isinstance(node, ast.FunctionDef) and node.name == "smbios_type0_strings")
        tuples = [tuple(item.value for item in node.elts) for node in ast.walk(function)
                  if isinstance(node, ast.Tuple) and len(node.elts) == 3
                  and all(isinstance(item, ast.Constant) and type(item.value) is int for item in node.elts)]
        self.assertEqual(tuples, [(0x04, 0x05, 0x08)])
        self.assertEqual(tuple(int(item, 16) for item in fields.split(",")), tuples[0])


@unittest.skipUnless(shutil.which("clang"), "clang is needed to build the differential driver")
class FirmwareIdentityDifferentialTests(unittest.TestCase):
    """The C check and the Python reference on the same synthetic tables."""

    @classmethod
    def setUpClass(cls):
        clang = lab.find_clang()
        if clang is None:
            raise AssertionError("find_clang does not find the clang that is on PATH")
        cls.work = tempfile.TemporaryDirectory()
        cls.folder = Path(cls.work.name)
        cls.program = cls.folder / ("firmware_identity_driver" + (".exe" if sys.platform == "win32" else ""))
        build = subprocess.run(
            [clang, "-std=c11", "-O1", "-Wall", "-Wextra", "-Werror", "-Wconversion", "-Wpedantic",
             str(DRIVER), str(SOURCE), str(SHA_SOURCE), "-o", str(cls.program)],
            capture_output=True, text=True, cwd=cls.folder, timeout=300, check=False)
        if build.returncode != 0:
            cls.work.cleanup()
            raise AssertionError("the differential driver does not build:\n" + build.stderr[-2000:])

    @classmethod
    def tearDownClass(cls):
        cls.work.cleanup()

    def run_corpus(self, tables):
        corpus = self.folder / "corpus.txt"
        tally = {}
        with open(corpus, "w", encoding="ascii", newline="\n") as handle:
            for table in tables:
                kind, value = outcome(table)
                tally[value if kind == "ERR" else "OK"] = tally.get(value if kind == "ERR" else "OK", 0) + 1
                handle.write(f"{table.hex() or '-'} {kind} {value}\n")
        result = subprocess.run([str(self.program), str(corpus)], capture_output=True, text=True,
                                timeout=300, check=False)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stderr, "")
        cases = sum(tally.values())
        refused = cases - tally.get("OK", 0)
        self.assertEqual(result.stdout,
                         f"[PASS] {cases} cases: {tally.get('OK', 0)} OK, {refused} refused alike\n")
        return tally

    def test_every_short_table(self):
        tables = [bytes(word) for size in range(7) for word in product(SYMBOLS, repeat=size)]
        self.assertEqual(len(tables), sum(len(SYMBOLS) ** size for size in range(7)))
        tally = self.run_corpus(tables)
        # Of the walk's refusals, a six-byte table can reach these.
        for message in (MESSAGES["HEADER_TRUNCATED"], MESSAGES["STRUCTURE_LENGTH"],
                        MESSAGES["STRINGS_UNTERMINATED"], MESSAGES["TYPE0_LENGTH"],
                        MESSAGES["TYPE0_MISSING"]):
            self.assertGreater(tally.get(message, 0), 0, message)

    def test_seeded_tables(self):
        rng = random.Random(SEED)
        tally = self.run_corpus(seeded_table(rng) for _ in range(SEEDED))
        self.assertEqual(sum(tally.values()), SEEDED)
        # Every outcome of the walk occurs, and OK for more than one table
        # in twenty (1573 with this seed).
        self.assertEqual(set(tally) - {"OK"}, set(MESSAGES.values()))
        self.assertGreater(tally["OK"], SEEDED // 20)

    def test_curated_rows(self):
        _, rows = native_rows()
        tally = self.run_corpus(row[4] for row in rows)
        self.assertEqual(tally["OK"], 16)

    def test_guard_pages_catch_a_read_outside_the_table(self):
        # A positive control: the driver reads the byte after, or before, a
        # table's place on purpose. The guard page catches the read and the
        # driver ends with a [FAIL] line, without a crash.
        for side in ("after", "before"):
            with self.subTest(side=side):
                result = subprocess.run([str(self.program), "--guard-control", side], capture_output=True,
                                        text=True, timeout=60, check=False)
                self.assertEqual((result.returncode, result.stdout, result.stderr),
                                 (1, f"[FAIL] case 0: read {side} the table\n", ""))

    def test_a_failure_is_reported(self):
        # The driver itself refuses a corpus whose outcome C does not give:
        # a table C accepts given as a refusal, and one C refuses given as
        # OK (review FR-T6). The OK branch's second check, "a changed
        # digest is not DIGEST", only a broken C can reach.
        rows = native_rows()[1]
        ok_table, ok_digest = rows[0][4], rows[0][3]
        refused_table = next(row[4] for row in rows if row[0] == "no_type0")
        cases = ((f"{ok_table.hex()} ERR {MESSAGES['TYPE0_MISSING']}\n",
                  "[FAIL] case 1: C refuses with another reason, or not at all\n"),
                 (f"{refused_table.hex()} OK {ok_digest}\n",
                  "[FAIL] case 1: Python gives OK, C does not\n"))
        for line, expected in cases:
            with self.subTest(expected=expected):
                corpus = self.folder / "wrong.txt"
                with open(corpus, "w", encoding="ascii", newline="\n") as handle:
                    handle.write(line)
                result = subprocess.run([str(self.program), str(corpus)], capture_output=True,
                                        text=True, timeout=60, check=False)
                self.assertEqual((result.returncode, result.stdout, result.stderr), (1, expected, ""))


if __name__ == "__main__":
    unittest.main()
