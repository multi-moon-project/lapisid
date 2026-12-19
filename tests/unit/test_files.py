"""Host-side tests of tools/lapisid_files.py, the shared complete-or-nothing
writer and key reader (docs/18 section 26), on synthetic files only.

The tool tests (test_lab_reference, test_platform_records and
test_reference_profiles) run the writer through each tool. These pin the
module's own contract at the corners that the review of the shared writer
and its re-review found (W1, W2, W3, W5, W6, W8, W10, T9 and RR-T1 to RR-T5
of docs/18 section 26.6, RW-4 to RW-7 of its second re-review, and FC-2,
FC-4, FT-1, FT-3 and FT-8 of the final review, and FX-C-1, FX-T-1, FX-T-4,
FX-T-5 and FX-T-7 of the review of its fixes): the hard-link fallback, an
interrupt during the cleanup, names that Windows does not keep or that end
in a separator, the key file's size limit, the file names and notes in a
[FAIL] line, and where the three tools install their Ctrl+C hook.
"""

import ast
import errno
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import textwrap
import unittest
import warnings
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
TOOLS_DIR = ROOT / "tools"
sys.path.insert(0, str(TOOLS_DIR))
import lapisid_files as files

KEY = bytes(range(32))  # the public fixture key, never a lab key


class Refused(Exception):
    """The error class these tests give the writer and the key reader."""


class PosixOs:
    """The os module as the writer sees it on a POSIX host: os.name is
    "posix", everything else is the real module (as in
    test_platform_records). Runs the hard-link branch on Windows too, since
    NTFS has hard links."""

    name = "posix"

    def __init__(self, **overrides):
        self.overrides = overrides
        self.calls = []

    def __getattr__(self, attribute):
        if attribute in self.overrides:
            override = self.overrides[attribute]

            def spy(*arguments, **keywords):
                self.calls.append((attribute, arguments, keywords))
                return override(*arguments, **keywords)
            return spy
        return getattr(os, attribute)


class FailingStream:
    """The stream of a new file that fails while it is written, after the
    start of the data reached the file. close works as on a real stream:
    closing twice does nothing."""

    def __init__(self, stream, error):
        self.stream = stream
        self.error = error

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False

    @property
    def closed(self):
        return self.stream.closed

    def close(self):
        self.stream.close()

    def write(self, data):
        self.stream.write(data[:4])
        self.stream.flush()
        raise self.error


class InterruptedOnEntry:
    """The stream of a new file whose with statement is interrupted as it
    begins: Ctrl+C delivered after create_new returned and its result was
    stored, before the with block owns the stream."""

    def __init__(self, stream):
        self.stream = stream

    def __enter__(self):
        raise KeyboardInterrupt

    def __exit__(self, *exc):
        self.close()
        return False

    @property
    def closed(self):
        return self.stream.closed

    def close(self):
        self.stream.close()


class InterruptedOnExit:
    """The stream of a new file whose with statement is interrupted as it
    ends: Ctrl+C after the data reached the disk, before __exit__ closes the
    file (the exit window of review W6)."""

    def __init__(self, stream):
        self.stream = stream

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        raise KeyboardInterrupt

    @property
    def closed(self):
        return self.stream.closed

    def close(self):
        self.stream.close()

    def write(self, data):
        return self.stream.write(data)

    def flush(self):
        self.stream.flush()

    def fileno(self):
        return self.stream.fileno()


def no_hard_links(source, target):
    raise OSError(errno.EPERM, "no hard links (simulated)")


def is_temporary(name):
    return re.fullmatch(r"\.lapisid-[0-9a-f]{32}\.tmp", name) is not None


def chain_notes(exc):
    """The notes of exc and of the exceptions a traceback shows before it,
    as the [FAIL] line shows them: from each exception to its __cause__
    when one is set, and otherwise to its __context__ unless 'raise ...
    from None' hid it. A note in a hidden context is not shown, so it
    does not name a leftover here either (writer review FY-D-19). Written
    here, not taken from the module, so that the sweep's oracle does not
    depend on the code it checks."""
    notes, seen = [], set()
    while exc is not None and id(exc) not in seen:
        seen.add(id(exc))
        notes += [note for note in getattr(exc, "__notes__", []) if note not in notes]
        if exc.__cause__ is not None:
            exc = exc.__cause__
        elif exc.__suppress_context__:
            exc = None
        else:
            exc = exc.__context__
    return notes


def noted_names(notes):
    """The file names that leftover notes name."""
    return [match.group(1) for note in notes
            for match in [re.fullmatch(r"the (?:temporary|partial) file (.+) could not be removed; delete it", note)]
            if match is not None]


class FolderTestCase(unittest.TestCase):
    def setUp(self):
        self.work = tempfile.TemporaryDirectory()
        self.folder = Path(self.work.name)

    def tearDown(self):
        self.work.cleanup()

    def names(self, folder=None):
        return sorted(os.listdir(self.folder if folder is None else folder))


class LinkFallbackTests(FolderTestCase):
    """link_new where the filesystem has no hard links: the data goes
    straight to a file created under the final name, which a failure or an
    interrupt must not leave there (review W1 and T7)."""

    DATA = b"complete data"

    def setUp(self):
        super().setUp()
        self.temp = self.folder / "complete.tmp"
        self.temp.write_bytes(self.DATA)
        self.path = self.folder / "out.json"

    def creating_final(self, create):
        """files.create_new as usual, except for self.path: create(path,
        real create_new) makes that one."""
        real = files.create_new

        def create_new(path):
            if Path(path) == self.path:
                return create(path, real)
            return real(path)
        return mock.patch.object(files, "create_new", create_new)

    def link_new_without_hard_links(self, create):
        with mock.patch.object(files, "os", PosixOs(link=no_hard_links)), self.creating_final(create):
            files.link_new(self.temp, self.path, self.DATA)

    def test_errnos_that_mean_no_hard_links(self):
        # T5: pinned here, not looped over from the module. ENOSYS: a FUSE
        # filesystem without link (re-review RW-6).
        self.assertEqual(files.NO_LINK_ERRNOS,
                         frozenset({errno.EPERM, errno.ENOTSUP, errno.EOPNOTSUPP, errno.ENOSYS}))
        self.assertNotIn(errno.EEXIST, files.NO_LINK_ERRNOS)

    def test_no_link_function_falls_back(self):
        # RW-6: ENOSYS from os.link is "no hard links", not a failure.
        def no_link_function(source, target):
            raise OSError(errno.ENOSYS, "Function not implemented (simulated)")
        with mock.patch.object(files, "os", PosixOs(link=no_link_function)):
            files.write_new_file(self.path, self.DATA, Refused)
        self.assertEqual(self.path.read_bytes(), self.DATA)
        self.assertEqual(self.names(), ["complete.tmp", "out.json"])

    def test_interrupt_on_return_from_open_leaves_no_final_file(self):
        # W1: Ctrl+C as open() returned left an empty file under the final
        # name, which refused every later run without --force.
        def create(path, real):
            real(path).close()
            raise KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt) as caught:
            self.link_new_without_hard_links(create)
        # The temporary file is the caller's to remove (write_new_file).
        self.assertEqual(self.names(), ["complete.tmp"])
        self.assertEqual(getattr(caught.exception, "__notes__", []), [])

    def test_failed_or_interrupted_write_leaves_no_final_file(self):
        for error in (OSError(errno.ENOSPC, "No space left on device (simulated)"), KeyboardInterrupt()):
            with self.subTest(error=type(error).__name__):
                with self.assertRaises(type(error)) as caught:
                    self.link_new_without_hard_links(lambda path, real, error=error: FailingStream(real(path), error))
                self.assertEqual(self.names(), ["complete.tmp"])
                self.assertEqual(getattr(caught.exception, "__notes__", []), [])

    def test_a_name_taken_meanwhile_is_left_alone(self):
        # os.link reports EEXIST before EPERM, so the fallback starts with
        # the name free. A file that another writer creates there before
        # open() runs makes open() fail, and that file is not this call's.
        def create(path, real):
            Path(path).write_bytes(b"other writer")
            return real(path)
        with self.assertRaises(FileExistsError):
            self.link_new_without_hard_links(create)
        self.assertEqual(self.path.read_bytes(), b"other writer")
        self.assertEqual(self.names(), ["complete.tmp", "out.json"])

    def test_a_partial_file_that_stays_is_named(self):
        # T7: the note that names a partial file left under the final name.
        error = OSError(errno.ENOSPC, "No space left on device (simulated)")
        with mock.patch.object(files, "discard", return_value=False):
            with self.assertRaises(OSError) as caught:
                self.link_new_without_hard_links(lambda path, real: FailingStream(real(path), error))
        self.assertEqual(caught.exception.__notes__,
                         ["the partial file out.json could not be removed; delete it"])
        self.assertEqual(self.path.read_bytes(), self.DATA[:4])
        # An interrupt during that cleanup goes out in the failure's place,
        # with the note while the partial file stays (re-review RW-5).
        self.path.unlink()
        with mock.patch.object(files, "discard", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt) as caught:
                self.link_new_without_hard_links(lambda path, real: FailingStream(real(path), error))
        self.assertEqual(caught.exception.__notes__,
                         ["the partial file out.json could not be removed; delete it"])
        self.assertIsInstance(caught.exception.__context__, OSError)
        self.assertEqual(self.path.read_bytes(), self.DATA[:4])
        # A partial file that is gone gets no note: the removal reports a
        # failure, but another process took the file; or an interrupt comes
        # once the removal has taken it (final review FT-3; the twins in
        # write_new_file: CleanupTests.test_note_only_for_what_stays).
        self.path.unlink()

        def gone_then(outcome):
            def discard(path):
                Path(path).unlink(missing_ok=True)
                if isinstance(outcome, BaseException):
                    raise outcome
                return outcome
            return discard
        for outcome, raised in ((False, OSError), (KeyboardInterrupt(), KeyboardInterrupt)):
            with self.subTest(raised=raised.__name__):
                fresh = OSError(errno.ENOSPC, "No space left on device (simulated)")  # error has a note
                with mock.patch.object(files, "discard", gone_then(outcome)):
                    with self.assertRaises(raised) as caught:
                        self.link_new_without_hard_links(lambda path, real: FailingStream(real(path), fresh))
                self.assertEqual(getattr(caught.exception, "__notes__", []), [])
                self.assertEqual(self.names(), ["complete.tmp"])

    def test_an_interrupt_in_the_later_cleanup_keeps_the_partial_file_note(self):
        # Final review FC-2: the final write fails, and the partial file
        # cannot be removed (every removal is refused); then a Ctrl+C comes
        # in the first pause of write_new_file's removal of its temporary
        # file. The interrupt carries that file's note only: the failure it
        # replaced, with the partial file's note, is the context of the
        # PermissionError during which it came. The [FAIL] line names both
        # files, and does not claim that --output is only ever written
        # complete.
        self.temp.unlink()
        error = OSError(errno.ENOSPC, "No space left on device (simulated)")
        pauses = []

        def pause(seconds):
            pauses.append(seconds)
            if len(pauses) == files.FILE_RETRIES:  # the temporary file's first
                raise KeyboardInterrupt

        def refused(path, *arguments, **keywords):
            raise PermissionError(errno.EACCES, "Permission denied (simulated)")
        with mock.patch.object(files, "os", PosixOs(link=no_hard_links)), \
                self.creating_final(lambda path, real: FailingStream(real(path), error)), \
                mock.patch.object(files.Path, "unlink", refused), mock.patch.object(files.time, "sleep", pause):
            with self.assertRaises(KeyboardInterrupt) as caught:
                files.write_new_file(self.path, self.DATA, Refused)
        self.assertEqual(len(pauses), files.FILE_RETRIES)
        temp = next(name for name in self.names() if is_temporary(name))
        self.assertEqual(self.names(), sorted([temp, "out.json"]))
        self.assertEqual(self.path.read_bytes(), self.DATA[:4])
        exc = caught.exception
        temp_note = f"the temporary file {temp} could not be removed; delete it"
        partial_note = "the partial file out.json could not be removed; delete it"
        self.assertEqual(exc.__notes__, [temp_note])
        self.assertIsInstance(exc.__context__, PermissionError)
        self.assertIs(exc.__context__.__context__, error)
        self.assertEqual(files.exception_notes(exc), [temp_note, partial_note])
        self.assertEqual(files.interrupted_line(exc, True),
                         f"[FAIL] interrupted; {temp_note}; {partial_note}")
        self.assertEqual(files.interrupted_line(exc, False),
                         f"[FAIL] interrupted; {temp_note}; {partial_note}")
        self.assertEqual(files.fail_line("reason", exc), f"[FAIL] reason; {temp_note}; {partial_note}")

    def test_both_files_reach_the_disk_complete(self):
        # T7: through write_new_file, the temporary file and then the file
        # under the final name are flushed at their full size.
        self.temp.unlink()
        sizes = []
        real_fsync = os.fsync

        def fsync(descriptor):
            sizes.append(os.fstat(descriptor).st_size)
            real_fsync(descriptor)
        with mock.patch.object(files, "os", PosixOs(link=no_hard_links, fsync=fsync)):
            files.write_new_file(self.path, self.DATA, Refused)
        self.assertEqual(sizes, [len(self.DATA), len(self.DATA)])
        self.assertEqual(self.path.read_bytes(), self.DATA)
        self.assertEqual(self.names(), ["out.json"])


class ForcedReplaceTests(FolderTestCase):
    """POSIX with force: os.replace, the new file taking the old one's
    permission bits first (review T3 and T4)."""

    def test_force_to_a_free_name_sets_no_mode(self):
        posix = PosixOs(chmod=lambda target, mode: None, replace=os.replace)
        with mock.patch.object(files, "os", posix):
            files.write_new_file(self.folder / "new.json", b"data", Refused, force=True)
        self.assertEqual([name for name, _, _ in posix.calls], ["replace"])
        self.assertEqual((self.folder / "new.json").read_bytes(), b"data")
        self.assertEqual(self.names(), ["new.json"])

    def test_force_gives_the_new_file_the_old_mode(self):
        # Windows reads 0o666 for both files, so the old mode comes from a
        # stat override: only keep_mode asks files.os for one.
        path = self.folder / "old.json"
        path.write_bytes(b"old")

        class Status:
            st_mode = 0o100640
        posix = PosixOs(stat=lambda target: Status, chmod=lambda target, mode: None, replace=os.replace)
        with mock.patch.object(files, "os", posix):
            files.write_new_file(path, b"new", Refused, force=True)
        self.assertEqual([name for name, _, _ in posix.calls], ["stat", "chmod", "replace"])
        (_, (stat_target,), _), (_, (chmod_target, mode), _), (_, (source, target), _) = posix.calls
        self.assertEqual((Path(stat_target), mode), (path, 0o640))
        self.assertTrue(is_temporary(Path(chmod_target).name))
        self.assertEqual((Path(source), Path(target)), (Path(chmod_target), path))
        self.assertEqual(path.read_bytes(), b"new")
        self.assertEqual(self.names(), ["old.json"])


@unittest.skipUnless(os.name == "nt", "these are Windows' rename and replace")
class WindowsPublishTests(FolderTestCase):
    """publish on Windows (re-review RR-T4: review T9's S10 and S11)."""

    def test_force_onto_a_read_only_file(self):
        # S10: keep_mode is POSIX only. On Windows it would copy the
        # read-only attribute to the temporary file, which could then not be
        # removed after the replace failed.
        path = self.folder / "bundle.json"
        path.write_bytes(b"old")
        os.chmod(path, stat.S_IREAD)
        try:
            with mock.patch.object(files.time, "sleep"):
                with self.assertRaises(PermissionError) as caught:
                    files.write_new_file(path, b"new", Refused, force=True)
        finally:
            os.chmod(path, stat.S_IREAD | stat.S_IWRITE)
        self.assertEqual(self.names(), ["bundle.json"])
        self.assertEqual(path.read_bytes(), b"old")
        self.assertEqual(getattr(caught.exception, "__notes__", []), [])

    def test_an_existing_output_is_refused_at_once(self):
        # S11: the already-exists refusal is not retried like a sharing
        # violation.
        path = self.folder / "out.json"
        path.write_bytes(b"old")
        renames = []
        real_rename = os.rename

        def rename(source, target):
            renames.append(Path(target).name)
            return real_rename(source, target)
        with mock.patch.object(files.os, "rename", rename), mock.patch.object(files.time, "sleep") as sleep:
            with self.assertRaises(Refused) as caught:
                files.write_new_file(path, b"new", Refused)
        self.assertEqual((renames, sleep.call_count), (["out.json"], 0))
        self.assertEqual(str(caught.exception), "out.json already exists; nothing was replaced (--force replaces it)")
        self.assertEqual(path.read_bytes(), b"old")
        self.assertEqual(self.names(), ["out.json"])


class CleanupTests(FolderTestCase):
    """The removal of a temporary file after a failure (review W3)."""

    def test_interrupt_while_the_removal_waits(self):
        # W3: Ctrl+C in a retry pause of the removal went out without a
        # note, though the temporary file stayed.
        def check(temporary):
            raise Refused("check failed")

        def held(path, missing_ok=False):
            raise PermissionError(errno.EACCES, "held by another process (simulated)")
        with mock.patch.object(Path, "unlink", held), \
                mock.patch.object(files.time, "sleep", side_effect=KeyboardInterrupt) as sleep:
            with self.assertRaises(KeyboardInterrupt) as caught:
                files.write_new_file(self.folder / "out.json", b"data", Refused, check=check)
        self.assertEqual(sleep.call_count, 1)
        leftover = self.names()
        self.assertEqual(len(leftover), 1)
        self.assertTrue(is_temporary(leftover[0]))
        self.assertEqual(caught.exception.__notes__,
                         [f"the temporary file {leftover[0]} could not be removed; delete it"])
        # The refused removal, then the failure it was cleaning up after.
        chain, context = [], caught.exception.__context__
        while context is not None:
            chain.append(type(context))
            context = context.__context__
        self.assertEqual(chain, [PermissionError, Refused])

    @unittest.skipUnless(os.name == "nt", "only Windows refuses to delete a file that is still open")
    def test_interrupt_before_the_with_block(self):
        # write_new_file closes the stream itself when its with block never
        # ran; Windows refuses to delete a file that is still open.
        opened = []
        real_create = files.create_new

        def create_new(path):
            opened.append(real_create(path))
            return InterruptedOnEntry(opened[-1])
        try:
            with mock.patch.object(files, "create_new", create_new), mock.patch.object(files.time, "sleep"):
                with self.assertRaises(KeyboardInterrupt) as caught:
                    files.write_new_file(self.folder / "out.json", b"data", Refused)
        finally:
            for stream in opened:
                stream.close()
        self.assertEqual(len(opened), 1)
        self.assertEqual(self.names(), [])
        self.assertEqual(getattr(caught.exception, "__notes__", []), [])

    @unittest.skipUnless(os.name == "nt", "only Windows refuses to delete a file that is still open")
    def test_interrupt_as_the_with_block_ends(self):
        # W6, the exit window (re-review RR-T2): Ctrl+C after the data
        # reached the disk and before __exit__ closed the file. The
        # pre-review module left the temporary file there, still open.
        opened = []
        real_create = files.create_new

        def create_new(path):
            opened.append(real_create(path))
            return InterruptedOnExit(opened[-1])
        try:
            with mock.patch.object(files, "create_new", create_new), mock.patch.object(files.time, "sleep"):
                with self.assertRaises(KeyboardInterrupt) as caught:
                    files.write_new_file(self.folder / "out.json", b"data", Refused)
        finally:
            for stream in opened:
                stream.close()
        self.assertEqual(len(opened), 1)
        self.assertEqual(self.names(), [])
        self.assertEqual(getattr(caught.exception, "__notes__", []), [])

    def test_a_file_exists_error_from_check_is_not_an_existing_output(self):
        # W4 (a), re-review RR-T3: only publish's FileExistsError is the
        # already-exists refusal; one from check is the check's own failure,
        # and the temporary file goes.
        def check(temporary):
            raise FileExistsError(errno.EEXIST, "File exists (simulated, from check)")
        with self.assertRaises(FileExistsError) as caught:
            files.write_new_file(self.folder / "out.json", b"data", Refused, check=check)
        self.assertEqual(caught.exception.strerror, "File exists (simulated, from check)")
        self.assertEqual(self.names(), [])
        self.assertEqual(getattr(caught.exception, "__notes__", []), [])

    def test_a_taken_temporary_name_is_left_alone(self):
        # The temporary name has 128 random bits. If it is taken all the
        # same, the file there is not this run's, and it stays as it is.
        name = ".lapisid-" + "01" * 16 + ".tmp"
        (self.folder / name).write_bytes(b"another writer's")
        with mock.patch.object(files.os, "urandom", return_value=b"\x01" * 16):
            with self.assertRaises(FileExistsError) as caught:
                files.write_new_file(self.folder / "out.json", b"data", Refused)
        self.assertEqual((self.folder / name).read_bytes(), b"another writer's")
        self.assertEqual(self.names(), [name])
        self.assertEqual(getattr(caught.exception, "__notes__", []), [])

    def test_note_only_for_what_stays(self):
        self.assertEqual(files.leftover_note("temporary file", self.folder / "lapisid-folder-marker" / "left.tmp"),
                         "the temporary file left.tmp could not be removed; delete it")

        def check(temporary):
            raise Refused("check failed")

        def run(discard):
            with mock.patch.object(files, "discard", discard):
                with self.assertRaises(BaseException) as caught:
                    files.write_new_file(self.folder / "out.json", b"data", Refused, check=check)
            return caught.exception

        def fails_after_removing(error):
            def discard(path):
                path.unlink()
                if isinstance(error, BaseException):
                    raise error
                return error
            return discard
        # Removed: no note.
        removed = run(files.discard)
        self.assertEqual((type(removed), getattr(removed, "__notes__", []), self.names()), (Refused, [], []))
        # Still there: the failure names it.
        stays = run(lambda path: False)
        leftover = self.names()
        self.assertEqual(len(leftover), 1)
        self.assertEqual(stays.__notes__, [f"the temporary file {leftover[0]} could not be removed; delete it"])
        (self.folder / leftover[0]).unlink()
        # A removal that failed on a file that is gone anyway, and an
        # interrupt during the removal of a file that is gone: no note.
        gone = run(fails_after_removing(False))
        self.assertEqual((type(gone), getattr(gone, "__notes__", []), self.names()), (Refused, [], []))
        interrupted = run(fails_after_removing(KeyboardInterrupt()))
        self.assertEqual((type(interrupted), getattr(interrupted, "__notes__", []), self.names()),
                         (KeyboardInterrupt, [], []))
        # An interrupt during the removal of a file that stays: the
        # interrupt names it, and the failure stays its context.
        held = run(mock.Mock(side_effect=KeyboardInterrupt))
        leftover = self.names()
        self.assertEqual(len(leftover), 1)
        self.assertIsInstance(held, KeyboardInterrupt)
        self.assertEqual(held.__notes__, [f"the temporary file {leftover[0]} could not be removed; delete it"])
        self.assertIsInstance(held.__context__, Refused)

    def test_the_note_is_built_before_the_failure(self):
        # RW-5: the cleanup runs no pathlib code, which an interrupt could
        # stop before the cleanup's try. The note is built when the
        # temporary name is fixed, before the file is created.
        events = []
        real_note, real_create = files.leftover_note, files.create_new

        def note(what, leftover):
            events.append(("note", what))
            return real_note(what, leftover)

        def create(path):
            events.append(("create", Path(path).suffix))
            return real_create(path)
        with mock.patch.object(files, "leftover_note", note), mock.patch.object(files, "create_new", create):
            files.write_new_file(self.folder / "out.json", b"data", Refused)
            self.assertEqual(events, [("note", "temporary file"), ("create", ".tmp")])
            events.clear()
            with mock.patch.object(files, "os", PosixOs(link=no_hard_links)):
                files.write_new_file(self.folder / "new.json", b"data", Refused)
        self.assertEqual(events, [("note", "temporary file"), ("create", ".tmp"), ("note", "partial file"),
                                  ("create", ".json")])
        self.assertEqual(self.names(), ["new.json", "out.json"])


class OutputNameTests(FolderTestCase):
    """check_output runs before any folder is made (review W5, W8, T9)."""

    # "x:out.json" and "a:b" look like a drive and a relative path to
    # ntpath.isreserved, which judges only the part after the drive (Python
    # 3.14), so only the character check refuses them (re-review RR-T1).
    RESERVED = ("NUL", "nul", "nul.json", "NUL .json", "CON", "PRN", "AUX", "CONIN$", "COM1", "com9.json",
                "LPT1", "out.json:stream", "ab:c", "x:out.json", "a:b", "out.json.", "out.json ", "out.json. ",
                "x?.json", "x*.json", "x<y", "x>y", 'x"y', "x|y", "x\x01y")
    ORDINARY = ("out.json", "null.json", "console.json", "com10.json", "nul_backup.json", "ref-profile.json",
                ".lapisid-0123.tmp", "out.json.bak")

    def test_reserved_on_windows(self):
        for name in self.RESERVED:
            with self.subTest(name=name):
                self.assertTrue(files.is_reserved_on_windows(name))
        for name in self.ORDINARY:
            with self.subTest(name=name):
                self.assertFalse(files.is_reserved_on_windows(name))
        self.assertEqual(files.WINDOWS_RESERVED_CHARACTERS,
                         frozenset('<>:"/\\|?*') | frozenset(chr(code) for code in range(32)))

    @unittest.skipUnless(os.name == "nt", "only Windows reserves these names")
    def test_reserved_outputs_are_refused_before_anything_is_made(self):
        for name in self.RESERVED:
            for force in (False, True):
                with self.subTest(name=name, force=force):
                    # Joined as text: pathlib would read "x:out.json" as a
                    # drive in a join, but keeps it as the last part here.
                    path = Path(str(self.folder / "sub") + os.sep + name)
                    self.assertEqual(path.name, name)
                    with self.assertRaises(Refused) as caught:
                        files.write_new_file(path, b"data", Refused, force=force)
                    self.assertEqual(str(caught.exception), "--output must name a file")
                    self.assertEqual(self.names(), [])

    def test_no_file_name_is_refused_before_anything_is_made(self):
        for path in (self.folder / "sub" / "..", Path("")):
            with self.subTest(path=str(path)):
                with self.assertRaises(Refused) as caught:
                    files.write_new_file(path, b"data", Refused)
                self.assertEqual(str(caught.exception), "--output must name a file")
                self.assertEqual(self.names(), [])
        # RW-4: pathlib drops a trailing separator or '.', so these names
        # wrote a file where a folder was meant ('lab-output/' as a file
        # lab-output, which the old .gitignore pattern 'lab-output/' missed).
        trailing = ["newdir/", "newdir/.", "x/./y/.", "x/..", "."]
        if os.altsep is not None or os.sep != "/":
            trailing += ["newdir" + os.sep, "newdir" + os.sep + "."]
        for name in trailing:
            for raw in (str(self.folder) + os.sep + name, os.fsencode(str(self.folder) + os.sep + name)):
                with self.subTest(name=name, raw=type(raw).__name__):
                    with self.assertRaises(Refused) as caught:
                        files.write_new_file(raw, b"data", Refused, force=True)
                    self.assertEqual(str(caught.exception), "--output must name a file")
                    self.assertEqual(self.names(), [])
        # The same names, as a path object, no longer end in the separator.
        self.assertEqual(files.check_output(self.folder / "plain", Refused), self.folder / "plain")
        (self.folder / "taken").mkdir()
        with self.assertRaises(Refused) as caught:
            files.write_new_file(self.folder / "taken", b"data", Refused, force=True)
        self.assertEqual(str(caught.exception), "taken is a folder; --output must name a file")
        self.assertEqual(self.names(), ["taken"])
        self.assertEqual(self.names(self.folder / "taken"), [])

    def test_no_file_name_is_refused_on_posix_too(self):
        # Off Windows only the name check refuses '' and '..'. On Windows
        # the reserved-name check refuses '..' as well (it ends in a dot),
        # which hid the POSIX case from the Windows run (run 33d, F-C3).
        with mock.patch.object(files, "os", PosixOs()):
            for path in (self.folder / "sub" / "..", Path("")):
                with self.subTest(path=str(path)):
                    with self.assertRaises(Refused) as caught:
                        files.write_new_file(path, b"data", Refused)
                    self.assertEqual(str(caught.exception), "--output must name a file")
                    self.assertEqual(self.names(), [])
            # Names that only Windows reserves are ordinary names there.
            for name in ("NUL.json", "out.json."):
                files.check_output(self.folder / name, Refused)
        self.assertEqual(self.names(), [])

    def test_missing_folders_are_made(self):
        path = self.folder / "a" / "b" / "out.json"
        files.write_new_file(path, b"data", Refused)
        self.assertEqual(path.read_bytes(), b"data")
        self.assertEqual(self.names(path.parent), ["out.json"])


class KeyReaderTests(FolderTestCase):
    """read_hex_key: the size limit (review W10) and its refusals."""

    def key_file(self, data):
        path = self.folder / "key.hex"
        path.write_bytes(data)
        return path

    def read(self, data):
        return files.read_hex_key(self.key_file(data), Refused, "test key file")

    def assert_refused(self, data):
        with self.assertRaises(Refused) as caught:
            self.read(data)
        self.assertEqual(str(caught.exception), "test key file must contain exactly 32 bytes as hex")

    def test_size_limit(self):
        self.assertEqual(files.KEY_FILE_MAX, 4096)
        digits = KEY.hex().encode("ascii")
        fill = files.KEY_FILE_MAX - len(digits)
        self.assertEqual(self.read(digits + b" " * fill), KEY)
        self.assertEqual(self.read(files.UTF8_BOM + digits + b"\n" * (fill - len(files.UTF8_BOM))), KEY)
        self.assert_refused(digits + b" " * (fill + 1))
        self.assert_refused(b" " * (fill + 1) + digits)
        # RR-T5: the limit counts the byte order mark too.
        self.assert_refused(files.UTF8_BOM + digits + b" " * (fill - len(files.UTF8_BOM) + 1))

    def test_reads_at_most_one_byte_past_the_limit(self):
        sizes = []
        real_open = Path.open

        class Recording:
            def __init__(self, stream):
                self.stream = stream

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                self.stream.close()
                return False

            def read(self, size=-1):
                sizes.append(size)
                return self.stream.read(size)
        path = self.key_file(b" " * (1 << 20))
        with mock.patch.object(Path, "open", lambda path, *a, **k: Recording(real_open(path, *a, **k))):
            with self.assertRaises(Refused) as caught:
                files.read_hex_key(path, Refused, "test key file")
        self.assertEqual(str(caught.exception), "test key file must contain exactly 32 bytes as hex")
        self.assertEqual(sizes, [files.KEY_FILE_MAX + 1])

    def test_only_ascii_whitespace_is_stripped(self):
        digits = KEY.hex().encode("ascii")
        self.assertEqual(self.read(b" \t\r\n\x0b\x0c" + digits + b"\x0c\x0b\n\r\t "), KEY)
        for around in (" ".encode("utf-8"), "　".encode("utf-8"), " ".encode("utf-8"),
                       b"\x00", b"\x1c"):
            with self.subTest(around=around):
                self.assert_refused(digits + around)
                self.assert_refused(around + digits)

    def test_unreadable_key_gives_the_reason_only(self):
        # T9: the reason is pinned for one case that reads the same on
        # every platform; no path and no content.
        missing = self.folder / "lapisid-folder-marker" / "key.hex"
        with self.assertRaises(Refused) as caught:
            files.read_hex_key(missing, Refused, "test key file")
        self.assertEqual(str(caught.exception), "cannot read the test key file (No such file or directory)")
        with self.assertRaises(Refused) as caught:
            files.read_hex_key(self.folder, Refused, "test key file")
        self.assertRegex(str(caught.exception), r"\Acannot read the test key file \([A-Za-z ]+\)\Z")
        self.assertNotIn(self.folder.name, str(caught.exception))


class DescribeTests(FolderTestCase):
    """describe: the text of a [FAIL] line names files, never folders
    (review W2)."""

    def test_os_errors_with_file_names(self):
        inside = self.folder / "lapisid-folder-marker"
        source, target = str(inside / "in.json"), str(inside / "out.json")
        cases = [
            (OSError(errno.ENOENT, "No such file or directory", source),
             "[Errno 2] No such file or directory: 'in.json'"),
            (OSError(errno.EXDEV, "Invalid cross-device link", source, None, target),
             "[Errno 18] Invalid cross-device link: 'in.json' -> 'out.json'"),
            (OSError(errno.ENOENT, "No such file or directory", os.fsencode(source)),
             "[Errno 2] No such file or directory: 'in.json'"),
            (OSError(errno.ENOENT, None, inside / "in.json"), "[Errno 2] FileNotFoundError: 'in.json'"),
            (OSError(errno.EBADF, "Bad file descriptor", 7), "[Errno 9] Bad file descriptor: 7"),
        ]
        for exc, text in cases:
            with self.subTest(text=text):
                self.assertEqual(files.describe(exc), text)
                self.assertNotIn("lapisid-folder-marker", files.describe(exc))

    def test_a_name_without_a_last_part(self):
        # RW-7: Path('Q:').name is '', which showed as ''.
        source = str(self.folder / "lapisid-folder-marker" / "in.json")
        roots = [os.sep] + (["Q:", "Q:\\", "\\\\server\\share\\"] if os.name == "nt" else [])
        for root in roots:
            with self.subTest(root=root):
                self.assertEqual(files.describe(OSError(errno.ENOENT, "No such file or directory", root)),
                                 "[Errno 2] No such file or directory: <drive or share root>")
                self.assertEqual(files.describe(OSError(errno.EXDEV, "Invalid cross-device link", source, None,
                                                        root)),
                                 "[Errno 18] Invalid cross-device link: 'in.json' -> <drive or share root>")
        share = "\\\\server\\share\\"
        if os.name == "nt":
            self.assertNotIn("server", files.describe(OSError(errno.ENOENT, "x", share)))
        else:
            # Final review FT-1: on POSIX a backslash is part of a file
            # name, so this is one name with no folder to hide.
            self.assertEqual(files.describe(OSError(errno.ENOENT, "x", share)), f"[Errno 2] x: {share!r}")
        self.assertEqual(files.NO_LAST_PART, "<drive or share root>")

    def test_the_working_folder_is_not_a_root(self):
        # Final review FC-4: '.' and '' name the working folder; pathlib
        # gives them no last part either, but they are no drive or share
        # root.
        for name in (".", "", b".", Path(".")):
            with self.subTest(name=name):
                self.assertEqual(files.describe(OSError(errno.EACCES, "Permission denied", name)),
                                 "[Errno 13] Permission denied: '.'")
        with self.assertRaises(OSError) as caught:
            Path(".").read_bytes()
        self.assertEqual(files.describe(caught.exception).rsplit(": ", 1)[1], "'.'")

    def test_everything_else_is_str(self):
        for exc in (OSError(errno.ENOSPC, "No space left on device"), OSError("disk: reason"),
                    OSError(), Refused("ref-profile.json already exists; nothing was replaced"),
                    ValueError("text")):
            with self.subTest(exc=repr(exc)):
                self.assertEqual(files.describe(exc), str(exc))

    def test_real_errors_name_no_folder(self):
        inside = self.folder / "lapisid-folder-marker"
        inside.mkdir()
        with self.assertRaises(OSError) as caught:
            (inside / "missing.json").read_bytes()
        text = files.describe(caught.exception)
        self.assertIn("'missing.json'", text)
        self.assertNotIn("lapisid-folder-marker", text)
        self.assertNotIn(self.folder.name, text)

    @unittest.skipUnless(os.name == "nt", "a WinError comes from Windows only")
    def test_windows_error_with_two_names(self):
        inside = self.folder / "lapisid-folder-marker"
        inside.mkdir()
        (inside / "a.txt").write_bytes(b"a")
        (inside / "b.txt").write_bytes(b"b")
        with self.assertRaises(OSError) as caught:
            os.rename(inside / "a.txt", inside / "b.txt")
        self.assertEqual(caught.exception.winerror, 183)
        self.assertEqual(files.describe(caught.exception),
                         f"[WinError 183] {caught.exception.strerror}: 'a.txt' -> 'b.txt'")


class FailLineTests(unittest.TestCase):
    """fail_line and interrupted_line: the closing [FAIL] line names the
    leftovers of the whole exception chain, each once, and a run that
    Ctrl+C stopped claims only what holds (final review FC-2)."""

    TEMP_NOTE = "the temporary file .lapisid-0.tmp could not be removed; delete it"
    PARTIAL_NOTE = "the partial file out.json could not be removed; delete it"

    def test_notes_along_the_chain_once_each(self):
        first, second, third = OSError(errno.ENOSPC, "first"), PermissionError("second"), KeyboardInterrupt()
        first.add_note(self.PARTIAL_NOTE)
        third.add_note(self.TEMP_NOTE)
        third.add_note(self.PARTIAL_NOTE)  # the same leftover, named twice
        second.__context__, third.__context__ = first, second
        self.assertEqual(files.exception_notes(third), [self.TEMP_NOTE, self.PARTIAL_NOTE])
        self.assertEqual(files.exception_notes(second), [self.PARTIAL_NOTE])
        self.assertEqual(files.fail_line("reason", third),
                         f"[FAIL] reason; {self.TEMP_NOTE}; {self.PARTIAL_NOTE}")

    def test_the_chain_that_a_traceback_shows(self):
        # Fix review FX-C-1: the notes come from the exceptions a traceback
        # shows: the cause of 'raise ... from cause', else the context,
        # which 'raise ... from None' hides. A tool hides a context so that
        # none of its input shows, and the json encoder's notes name the
        # input's keys.
        def raised(how):
            try:
                try:
                    first = OSError("first")
                    first.add_note("context note")
                    raise first
                except OSError:
                    cause = OSError("cause")
                    cause.add_note("cause note")
                    if how == "from cause":
                        raise Refused("outer") from cause
                    if how == "from None":
                        raise Refused("outer") from None
                    raise Refused("outer")
            except Refused as outer:
                return outer
        self.assertEqual(files.exception_notes(raised("from cause")), ["cause note"])
        self.assertEqual(files.exception_notes(raised("from None")), [])
        self.assertEqual(files.exception_notes(raised("in the handler")), ["context note"])
        self.assertEqual(files.fail_line("reason", raised("from None")), "[FAIL] reason")
        # A cause's own context is shown too, unless it is hidden.
        outer = raised("from cause")
        context = OSError("context of the cause")
        context.add_note("its note")
        outer.__cause__.__context__ = context
        self.assertEqual(files.exception_notes(outer), ["cause note", "its note"])
        outer.__cause__.__suppress_context__ = True
        self.assertEqual(files.exception_notes(outer), ["cause note"])

    def test_a_loop_in_the_chain_ends(self):
        # In a child process with a time limit: a walk that does not end
        # fails the test and is stopped, instead of hanging the gate (fix
        # review FX-T-7). A thread would keep running and slow every later
        # test past any limit (run 33k, N13).
        code = textwrap.dedent("""\
            import json, sys
            sys.path.insert(0, sys.argv[1])
            import lapisid_files as files
            first, second = OSError("first"), OSError("second")
            first.add_note("first note")
            second.add_note("second note")
            first.__context__, second.__context__ = second, first
            caused, cause = OSError("caused"), OSError("cause")
            caused.add_note("caused note")
            cause.add_note("cause note")
            caused.__cause__, cause.__cause__ = cause, caused
            # A loop that does not pass through the start (writer review
            # FY-T-4): c's context is a, and a and b are each other's
            # cause, as raise a from b, then raise b from a, leave them.
            a, b, c = OSError("a"), OSError("b"), OSError("c")
            a.add_note("note a")
            b.add_note("note b")
            a.__cause__, b.__cause__, c.__context__ = b, a, a
            print(json.dumps([files.exception_notes(first), files.exception_notes(caused),
                              files.exception_notes(c)]))
            """)
        result = subprocess.run([sys.executable, "-I", "-c", code, str(TOOLS_DIR)], text=True, encoding="utf-8",
                                errors="backslashreplace", env=dict(os.environ, NO_COLOR="1"),
                                stdin=subprocess.DEVNULL, capture_output=True, timeout=30, check=False)
        self.assertEqual((result.returncode, result.stderr), (0, ""))
        self.assertEqual(json.loads(result.stdout),
                         [["first note", "second note"], ["caused note", "cause note"], ["note a", "note b"]])

    def test_no_exception_no_notes(self):
        self.assertEqual(files.exception_notes(None), [])
        self.assertEqual(files.exception_notes(OSError("bare")), [])
        self.assertEqual(files.fail_line("reason"), "[FAIL] reason")

    def test_interrupted_line(self):
        plain, temp_only, partial = KeyboardInterrupt(), KeyboardInterrupt(), KeyboardInterrupt()
        temp_only.add_note(self.TEMP_NOTE)
        partial.add_note(files.leftover_note(files.PARTIAL_FILE, Path("out.json")))
        written = "[FAIL] interrupted; --output is only ever written complete"
        self.assertEqual(files.interrupted_line(plain, True), written)
        self.assertEqual(files.interrupted_line(plain, False), "[FAIL] interrupted")
        self.assertEqual(files.interrupted_line(temp_only, True), f"{written}; {self.TEMP_NOTE}")
        self.assertEqual(files.interrupted_line(temp_only, False), f"[FAIL] interrupted; {self.TEMP_NOTE}")
        # A partial file under the final name contradicts "only ever
        # written complete"; it can be the context's note only.
        self.assertEqual(files.interrupted_line(partial, True), f"[FAIL] interrupted; {self.PARTIAL_NOTE}")
        temp_only.__context__ = partial
        self.assertEqual(files.interrupted_line(temp_only, True),
                         f"[FAIL] interrupted; {self.TEMP_NOTE}; {self.PARTIAL_NOTE}")
        # The partial file's note first: a Ctrl+C in the partial file's own
        # removal, then a temporary file that stays (fix review FX-T-4).
        partial_first = KeyboardInterrupt()
        partial_first.add_note(self.PARTIAL_NOTE)
        partial_first.add_note(self.TEMP_NOTE)
        self.assertEqual(files.interrupted_line(partial_first, True),
                         f"[FAIL] interrupted; {self.PARTIAL_NOTE}; {self.TEMP_NOTE}")
        self.assertEqual(files.PARTIAL_FILE, "partial file")
        self.assertEqual(files.INTERRUPTED, "interrupted")
        self.assertEqual(files.INTERRUPTED_WRITING, "interrupted; --output is only ever written complete")


class HookPlacementTests(unittest.TestCase):
    """The Ctrl+C hook (_interrupted) of the three tools that write files
    (docs/18 section 26, WR22): installed only when the tool runs as
    __main__, right after its docstring and import sys and so before any
    other import, and the same in all three (fix review FX-T-1, FX-T-5,
    FX-C-4)."""

    TOOLS = ("lapisid_reference_profiles.py", "lapisid_platform_records.py", "lapisid_lab_reference.py")

    def test_the_hook_comes_first(self):
        stanzas = []
        for name in self.TOOLS:
            with self.subTest(tool=name):
                tree = ast.parse((TOOLS_DIR / name).read_text(encoding="utf-8"))
                docstring, import_sys, guard = tree.body[:3]
                self.assertIsInstance(docstring, ast.Expr)
                self.assertIsInstance(docstring.value, ast.Constant)
                self.assertIsInstance(docstring.value.value, str)
                self.assertEqual(ast.dump(import_sys), ast.dump(ast.parse("import sys").body[0]))
                self.assertIsInstance(guard, ast.If)
                self.assertEqual(ast.dump(guard.test), ast.dump(ast.parse('__name__ == "__main__"').body[0].value))
                self.assertEqual(guard.orelse, [])
                hook, install = guard.body
                self.assertIsInstance(hook, ast.FunctionDef)
                self.assertEqual(hook.name, "_interrupted")
                self.assertEqual(ast.dump(install), ast.dump(ast.parse("sys.excepthook = _interrupted").body[0]))
                # No __future__ import, which would run before the hook.
                self.assertFalse([node for node in ast.walk(tree)
                                  if isinstance(node, ast.ImportFrom) and node.module == "__future__"])
                stanzas.append(ast.dump(guard))
        self.assertEqual(len(set(stanzas)), 1)

    def test_an_import_installs_no_hook(self):
        # An importer, such as the lab tool, these tests or an interactive
        # session, keeps the hook it had, which is not Python's own where
        # the installation's sitecustomize sets one (writer review FY-T-5).
        code = ("import sys; before = sys.excepthook; sys.path.insert(0, sys.argv[1]); "
                "import lapisid_reference_profiles, lapisid_platform_records, lapisid_lab_reference; "
                "print(sys.excepthook is before)")
        result = subprocess.run([sys.executable, "-I", "-c", code, str(TOOLS_DIR)], text=True, encoding="utf-8",
                                errors="backslashreplace", env=dict(os.environ, NO_COLOR="1"),
                                stdin=subprocess.DEVNULL, capture_output=True, timeout=120, check=False)
        self.assertEqual((result.returncode, result.stdout, result.stderr), (0, "True\n", ""))


class SweepInjector:
    """Raises KeyboardInterrupt at the point numbered target of a run: a
    Python function's entry, a C call's return or a backward jump, the
    points where CPython raises a pending interrupt (sys.monitoring).
    Points in this file, the test's own code, are not counted."""

    TOOL = 4

    def __init__(self):
        self.own = os.path.normcase(os.path.abspath(__file__))
        self.active = False
        self.target = None
        self.count = 0

    def outside(self, code):
        return self.active and os.path.normcase(code.co_filename) != self.own

    def hit(self):
        index, self.count = self.count, self.count + 1
        if index == self.target:
            raise KeyboardInterrupt

    def py_start(self, code, offset):
        if self.outside(code):
            self.hit()

    def call(self, code, offset, callable_, arg0):
        return None

    def c_return(self, code, offset, callable_, arg0):
        if self.outside(code):
            callable_ = arg0 = None  # the interrupt's traceback keeps no file object alive
            self.hit()

    def jump(self, code, offset, destination):
        if destination < offset and self.outside(code):
            self.hit()

    def install(self):
        monitoring = sys.monitoring
        monitoring.use_tool_id(self.TOOL, "lapisid-interrupt-sweep")
        events = monitoring.events
        monitoring.register_callback(self.TOOL, events.PY_START, self.py_start)
        monitoring.register_callback(self.TOOL, events.CALL, self.call)
        monitoring.register_callback(self.TOOL, events.C_RETURN, self.c_return)
        monitoring.register_callback(self.TOOL, events.JUMP, self.jump)
        monitoring.set_events(self.TOOL, events.PY_START | events.CALL | events.JUMP)

    def uninstall(self):
        sys.monitoring.set_events(self.TOOL, 0)
        sys.monitoring.free_tool_id(self.TOOL)


@unittest.skipUnless(hasattr(sys, "monitoring"), "the sweep needs sys.monitoring (Python 3.12)")
class InterruptSweepTests(unittest.TestCase):
    """One Ctrl+C at each point where Python can raise it, one run per
    point, through write_new_file: no run may leave a lost output, a
    partial output or a temporary file that no note names, a note that
    names a file that is not there, a file still open or any other file.
    The notes are those of the exception chain, which the [FAIL] line
    shows (lapisid_files.fail_line). A scenario whose own failure comes
    first sweeps its cleanup too. Before the cleanup began with its try
    statement (re-review RW-5), four points of "exists" and "checkfail",
    nine of "heldfail" (four at the start of the cleanup, five at its end
    between a failed removal and its note) and seven of the POSIX
    fallback's (three for the partial file, four for the temporary file)
    left a file without a note (final review FT-8). An interrupt that
    stops a removal leaves the file named in a note, which is allowed."""

    DATA = b'{"complete": true}\n' * 64
    OLD = b"old file\n"

    def setUp(self):
        self.injector = SweepInjector()
        try:
            self.injector.install()
        except ValueError:
            self.skipTest("another tool holds the sys.monitoring tool id")
        self.addCleanup(self.injector.uninstall)

    def scenario(self, name, folder):
        """(write_new_file keywords, patches, whether an old output exists,
        what holds the temporary file open)"""
        out = folder / "out.json"
        keywords, patches, held = {}, [mock.patch.object(files, "FILE_RETRY_PAUSE", 0)], []
        if name in ("exists", "force"):
            out.write_bytes(self.OLD)
        if name == "force":
            keywords["force"] = True
        if name == "checkfail":
            def check(temporary):
                raise Refused("check failed")
            keywords["check"] = check
        if name == "heldfail":
            # The temporary file is held open when check fails: on Windows
            # its removal fails, with retries.
            def check(temporary):
                held.append(open(temporary, "rb"))
                raise Refused("check failed")
            keywords["check"] = check
        if name == "posix-nolink-writefail":
            def link(source, target):  # link(2) on FAT: EEXIST first, else EPERM
                if os.path.lexists(target):
                    raise FileExistsError(errno.EEXIST, "File exists", str(target))
                raise PermissionError(errno.EPERM, "Operation not permitted")
            real_write_synced, calls = files.write_synced, []

            def write_synced(stream, data):
                calls.append(len(data))
                if len(calls) == 2:  # the final name, half written
                    stream.write(data[:len(data) // 2])
                    stream.flush()
                    raise OSError(errno.ENOSPC, "No space left on device (simulated)")
                return real_write_synced(stream, data)
            patches += [mock.patch.object(files, "os", PosixOs(link=link)),
                        mock.patch.object(files, "write_synced", write_synced)]
        return out, keywords, patches, out.exists(), held

    def run_once(self, name, target):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as work:
            folder = Path(work)
            out, keywords, patches, old, held = self.scenario(name, folder)
            self.injector.target, self.injector.count = target, 0
            failure = None
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", ResourceWarning)
                for patch in patches:
                    patch.start()
                try:
                    self.injector.active = True
                    try:
                        files.write_new_file(out, self.DATA, Refused, **keywords)
                    finally:
                        self.injector.active = False
                except BaseException as exc:
                    failure = exc
                finally:
                    for patch in reversed(patches):
                        patch.stop()
                    for stream in held:
                        stream.close()
            count = self.injector.count
            names = sorted(os.listdir(folder))
            temporaries = [name for name in names if is_temporary(name)]
            notes = chain_notes(failure)
            problems = [f"false note: {name}" for name in noted_names(notes) if name not in names]
            if out.exists():
                # A partial file under the final name (POSIX fallback) is
                # removed, or named in a note when an interrupt stops that.
                if out.read_bytes() not in (self.DATA, self.OLD):
                    if not any("partial file out.json" in note for note in notes):
                        problems.append("partial output not named")
                elif old and out.read_bytes() != self.OLD and not keywords.get("force"):
                    problems.append("old output replaced")
            elif old:
                problems.append("old output lost")
            problems += [f"{name} not named" for name in temporaries
                         if not any(name in note for note in notes)]
            problems += [f"other file {name}" for name in names if name != "out.json" and name not in temporaries]
            for name in names:  # Windows refuses to rename a file that is open
                try:
                    os.rename(folder / name, folder / (name + ".probe"))
                    os.rename(folder / (name + ".probe"), folder / name)
                except PermissionError:
                    problems.append(f"{name} still open")
            return count, failure, problems

    def sweep(self, name, expected):
        count, failure, problems = self.run_once(name, None)
        self.assertEqual(problems, [])
        self.assertEqual(type(failure), expected)
        self.assertGreater(count, 50)
        flagged = []
        for target in range(count):
            _, failure, problems = self.run_once(name, target)
            if problems:
                flagged.append((target, type(failure).__name__, problems))
        self.assertEqual(flagged, [])

    def test_new_output(self):
        self.sweep("new", type(None))

    def test_existing_output(self):
        self.sweep("exists", Refused)

    def test_forced_replace(self):
        self.sweep("force", type(None))

    def test_failed_check(self):
        self.sweep("checkfail", Refused)

    def test_failed_check_with_the_file_held(self):
        self.sweep("heldfail", Refused)

    def test_failed_write_without_hard_links(self):
        self.sweep("posix-nolink-writefail", OSError)


if __name__ == "__main__":
    unittest.main()
