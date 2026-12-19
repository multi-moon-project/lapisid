#!/usr/bin/env python3
"""Write a new file complete or not at all, and read a provisioned hex key.

Shared by tools/lapisid_reference_profiles.py, tools/lapisid_platform_records.py
and tools/lapisid_lab_reference.py (docs/18 section 26). Standard library
only. Nothing here reads, returns or prints more of a key file than the key
its caller asked for, and no message carries a file's content.
"""
from __future__ import annotations

import errno
import functools
import ntpath
import os
import re
import stat
import sys
import time
from pathlib import Path, PureWindowsPath

# Windows refuses to rename or delete a file that another process holds open
# without FILE_SHARE_DELETE (a backup, indexer or antivirus reader); such a
# hold usually ends within a second, so both are tried FILE_RETRIES times in
# all, with FILE_RETRY_PAUSE seconds between two attempts.
FILE_RETRIES = 10
FILE_RETRY_PAUSE = 0.1
# os.link fails with one of these where the filesystem has no hard links:
# EPERM on FAT and exFAT (link(2)), ENOTSUP or EOPNOTSUPP on some network
# and FUSE filesystems, and ENOSYS on a FUSE filesystem without link (sshfs
# without its hard-link extension; Linux before 6.15 unless backported).
# EEXIST, an existing output, is not among them: the name lookup reports it
# before the filesystem's link runs.
NO_LINK_ERRNOS = frozenset({errno.EPERM, errno.ENOTSUP, errno.EOPNOTSUPP, errno.ENOSYS})
KEY_TEXT = re.compile(rb"[0-9A-Fa-f]{64}")
UTF8_BOM = b"\xef\xbb\xbf"
# A key file is 64 hex digits with some whitespace; anything longer than
# this is refused without being read further.
KEY_FILE_MAX = 4096
# The already-exists refusal of a tool with --force names it.
FORCE_HINT = " (--force replaces it)"
# Characters Windows refuses in a file name ("Naming Files, Paths, and
# Namespaces"): the ASCII control characters and <>:"/\|?*.
WINDOWS_RESERVED_CHARACTERS = frozenset('<>:"/\\|?*') | frozenset(map(chr, range(32)))
# The [FAIL] reason of a run that Ctrl+C stopped; a command that writes
# --output adds that it is only ever written complete (write_new_file),
# unless a note names a partial file under the final name (interrupted_line).
INTERRUPTED = "interrupted"
INTERRUPTED_WRITING = "interrupted; --output is only ever written complete"
# What link_new's note calls the file it wrote under the final name.
PARTIAL_FILE = "partial file"
# describe's stand-in for a name without a last part ('Q:', a share root).
NO_LAST_PART = "<drive or share root>"


def retry(operation):
    """operation(), retried while Windows reports a sharing violation
    (PermissionError), FILE_RETRIES attempts in all."""
    for attempt in range(1, FILE_RETRIES + 1):
        try:
            return operation()
        except PermissionError:
            if attempt == FILE_RETRIES:
                raise
            time.sleep(FILE_RETRY_PAUSE)


def discard(path):
    """Remove path if it is there; True once it is gone. Never raises: the
    caller is handling the error that matters."""
    try:
        retry(lambda: path.unlink(missing_ok=True))
    except OSError:
        return False
    return True


def leftover_note(what, leftover):
    """The note that names leftover, a what (temporary file, partial file),
    when the cleanup after a failure cannot remove it.

    Each writer builds its note as soon as the name is fixed, and its
    handler for a failure begins with the try statement of the cleanup,
    which removes the file and, if it is still there afterwards, adds the
    note: to the failure, or to an interrupt (Ctrl+C) raised during the
    cleanup, its retry pauses included, which then goes out in the
    failure's place. A name that was never created (open failed) gets no
    note, nor one that the failure made impossible to create. Python raises
    a pending interrupt only on a function's entry, a call's return and a
    backward jump, so none can come between a failure and that try. One
    that comes inside the cleanup's own except clause, or in write_new_file
    between a failure before the temporary file's stream existed and the
    try, can still leave the file without a note: that takes a second
    Ctrl+C within microseconds of the first, which pressing the keys does
    not produce (docs/18 section 26)."""
    return f"the {what} {leftover.name} could not be removed; delete it"


def create_new(path):
    """A binary stream on a new file at path, created only if nothing is
    there (open mode "x": FileExistsError otherwise), with mode 0600 where
    modes apply (POSIX). On Windows the mode only clears the read-only
    attribute, and the file gets the folder's inherited ACL.

    The opener is a functools.partial of os.open, both C code, so no Python
    code runs between the file's creation and the stream that owns its
    descriptor. An interrupt (Ctrl+C) that Python raises on return drops
    the stream, which closes the file, so the caller can still remove it.
    A Python opener, or os.open followed by os.fdopen, would lose the bare
    descriptor there, and Windows refuses to delete a file that is still
    open."""
    return open(path, "xb", opener=functools.partial(os.open, mode=0o600))


def write_synced(stream, data):
    """data into stream, out of Python's buffer, then to the disk."""
    stream.write(data)
    stream.flush()
    os.fsync(stream.fileno())


def keep_mode(temp, path):
    """POSIX with force: os.replace puts a new file in the old one's place,
    so the new one first takes the old one's permission bits."""
    try:
        mode = stat.S_IMODE(os.stat(path).st_mode)
    except FileNotFoundError:
        return
    os.chmod(temp, mode)


def link_new(temp, path, data):
    """POSIX without force: a hard link refuses an existing path. Where the
    filesystem has no hard links (FAT, exFAT, some network shares; see
    NO_LINK_ERRNOS), data is written straight to a file created only if
    path does not exist. If that write fails or is interrupted, the file is
    removed again, or named in a note if it cannot be (leftover_note). A
    partial file under the final name can stay without one only after a
    hard stop or a power loss during the write, or a second Ctrl+C within
    microseconds of the first (leftover_note)."""
    try:
        os.link(temp, path)
    except OSError as exc:
        if exc.errno not in NO_LINK_ERRNOS:
            raise
        note = leftover_note(PARTIAL_FILE, path)
        try:
            with create_new(path) as stream:
                write_synced(stream, data)
        except FileExistsError:
            raise  # path was taken meanwhile: not this call's file
        except BaseException as failure:
            # path did not exist when os.link failed (link reports EEXIST
            # before EPERM), so a file there now is this call's, an
            # interrupt on return from open() included. The one exception,
            # a file another process made in between and an interrupt before
            # open() ran, is an accepted double race.
            try:
                if not discard(path) and os.path.lexists(path):
                    failure.add_note(note)
            except BaseException as late:  # an interrupt during the cleanup
                if os.path.lexists(path):
                    late.add_note(note)
                raise
            raise
    os.unlink(temp)


def publish(temp, path, force, data):
    """Give the complete file temp the name path. With force, os.replace
    swaps the old file for the new one in one step. Without it, nothing is
    replaced: os.rename on Windows refuses an existing path (MoveFileExW
    without MOVEFILE_REPLACE_EXISTING), and so does a hard link elsewhere
    (link_new)."""
    if force:
        if os.name != "nt":
            keep_mode(temp, path)
        retry(lambda: os.replace(temp, path))
    elif os.name == "nt":
        retry(lambda: os.rename(temp, path))
    else:
        link_new(temp, path, data)


def is_reserved_on_windows(name):
    """True for a name Windows does not keep as given: one with a character
    that Windows refuses in a file name (WINDOWS_RESERVED_CHARACTERS; ':'
    would address an NTFS stream of another file); one ending in a dot or
    a space, which Windows drops; and a device name such as NUL, CON or
    COM1, with or without an extension. The characters are checked here,
    not left to the library, so Python 3.11 to 3.14 refuse the same names."""
    if WINDOWS_RESERVED_CHARACTERS.intersection(name) or name.rstrip(" .") != name:
        return True
    isreserved = getattr(ntpath, "isreserved", None)  # Python 3.13 and later
    if isreserved is not None:
        return isreserved(name)
    return PureWindowsPath(name).is_reserved()


def check_output(path, error):
    """Refuse with error, before anything is written or any folder made, an
    output that names no file, and return it as a Path otherwise. path is
    the name as given, a str or a path. Refused is a name whose last part
    as given (os.path.basename, which is empty after a trailing separator)
    is empty, '.' or '..': pathlib drops a trailing separator or '.', so
    'new/' or 'new/.' would be written as a file new where a folder was
    meant (re-review RW-4). Refused too are an existing folder and, on
    Windows, a name that Windows would not keep as given
    (is_reserved_on_windows)."""
    raw = os.fsdecode(path)
    path = Path(raw)
    if (os.path.basename(raw) in ("", ".", "..")
            or (os.name == "nt" and is_reserved_on_windows(path.name))):
        raise error("--output must name a file")
    if path.is_dir():
        raise error(f"{path.name} is a folder; --output must name a file")
    return path


def write_new_file(path, data, error, force=False, check=None, hint=FORCE_HINT):
    """Write the bytes data to path complete or not at all.

    path is checked first (check_output; error is the exception class of
    every refusal here) and its folder is created. data goes to a new file
    .lapisid-<128 random bits>.tmp in that folder, whose name does not grow
    with path's. It is flushed to the disk, check(temporary path) runs if
    given, and only then does the file take path's name (publish). Without
    force an existing path is refused with "<name> already exists; nothing
    was replaced" and hint. On any failure, an interrupt included, the
    temporary file is removed by name, so a failed run leaves the old file,
    or no file, and never a partial one (except where link_new must write
    the final name directly). If the removal fails too, the error gains a
    note that names the leftover (leftover_note, which also says what a
    second Ctrl+C within microseconds can still leave unnamed). A new file
    has mode 0600 where modes apply. With force, a replaced file is not
    written through: a link to it, symbolic or hard, is replaced by the new
    file, and other names of a hard-linked file keep the old content. Where
    modes apply, the new file takes the old file's mode, and a read-only
    file is replaced as well; Windows refuses to replace a read-only file.
    On Windows the new file gets the folder's inherited ACL, not an ACL set
    on the old file by hand.
    """
    path = check_output(path, error)
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.parent / f".lapisid-{os.urandom(16).hex()}.tmp"
    note = leftover_note("temporary file", temp)
    stream = None
    try:
        stream = create_new(temp)
        with stream:
            write_synced(stream, data)
        if check is not None:
            check(temp)
        try:
            publish(temp, path, force, data)
        except FileExistsError:
            raise error(f"{path.name} already exists; nothing was replaced"
                        f"{'' if force else hint}") from None
    except BaseException as exc:
        if stream is None and isinstance(exc, FileExistsError):
            raise  # the temporary name was taken (2^-128): not this run's file
        try:
            # Still open: the with block never ran, or an interrupt came
            # before its __exit__ closed the file (review W6).
            if stream is not None and not stream.closed:
                try:
                    stream.close()
                except OSError:
                    pass  # the descriptor is closed anyway; exc is what matters
            if not discard(temp) and os.path.lexists(temp):
                exc.add_note(note)
        except BaseException as late:  # an interrupt during the cleanup
            if os.path.lexists(temp):
                late.add_note(note)
            raise
        raise


def read_hex_key(path, error, what):
    """Read one explicitly provisioned 32-byte key, never print it.

    The file holds exactly 64 hex digits, with ASCII whitespace around them
    and optionally after a UTF-8 byte order mark, which Windows PowerShell
    5.1 writes with -Encoding utf8. A file of more than KEY_FILE_MAX bytes
    is refused, and the read stops one byte past that limit (the buffered
    stream may still take one buffer from the disk), so a huge file or a
    device does not hang the tool. what names the file in refusals (error
    is their exception class); no message carries the file's content or
    its path.
    """
    try:
        with Path(path).open("rb") as stream:
            data = stream.read(KEY_FILE_MAX + 1)
    except OSError as exc:
        raise error(f"cannot read the {what} ({exc.strerror or type(exc).__name__})") from None
    if len(data) > KEY_FILE_MAX:
        raise error(f"{what} must contain exactly 32 bytes as hex")
    if data.startswith(UTF8_BOM):
        data = data[len(UTF8_BOM):]
    data = data.strip()
    if KEY_TEXT.fullmatch(data) is None:
        raise error(f"{what} must contain exactly 32 bytes as hex")
    return bytes.fromhex(data.decode("ascii"))


def _last_part(name):
    """A file name of an OSError as describe shows it: the last part of a
    path, quoted; NO_LAST_PART for a path that has none because it is a
    root ('Q:', a share root, '/'); '.' for the working folder ('.' or
    ''), which pathlib gives no last part either (final review FC-4);
    anything else (a descriptor number) as it is."""
    if not isinstance(name, (str, bytes, os.PathLike)):
        return repr(name)
    path = Path(os.fsdecode(name))
    if path.name:
        return repr(path.name)
    return NO_LAST_PART if path.anchor else repr(".")


def describe(exc):
    """exc as the text of a [FAIL] line. An OSError that carries a file name
    gives its code, its reason and only the last part of each name, never
    the folder, which can hold the account name (_last_part). Anything else
    gives str(exc). The tools build their own messages from file names
    only, and an OSError that Windows or POSIX raised without a file name
    says only its code and reason; an OSError that library code builds can
    say more (tempfile lists the folders it tried), so a caller turns such
    a one into its own message first (re-review RW-3)."""
    if not isinstance(exc, OSError) or (exc.filename is None and exc.filename2 is None):
        return str(exc)
    code = getattr(exc, "winerror", None)
    if code is not None:
        text = f"[WinError {code}] "
    elif exc.errno is not None:
        text = f"[Errno {exc.errno}] "
    else:
        text = ""
    text += exc.strerror or type(exc).__name__
    names = [_last_part(name) for name in (exc.filename, exc.filename2) if name is not None]
    return text + ": " + " -> ".join(names)


def exception_notes(exc):
    """The notes of exc and of the exceptions a traceback shows before it,
    each once, exc's first: from each exception to its __cause__ when one
    is set, and otherwise to its __context__ unless 'raise ... from None'
    hid it. An interrupt during a cleanup goes out with the note of its own
    leftover only, the failure it replaced, with its note, as its context
    (final review FC-2). A hidden context stays hidden: a tool hides one so
    that nothing of its input shows, and the json encoder's notes name the
    input's keys (fix review FX-C-1)."""
    notes, seen = [], set()
    current = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        for note in getattr(current, "__notes__", None) or []:
            if note not in notes:
                notes.append(note)
        if current.__cause__ is not None:
            current = current.__cause__
        elif not current.__suppress_context__:
            current = current.__context__
        else:
            current = None
    return notes


def fail_line(reason, exc=None):
    """The closing [FAIL] line: reason, then the notes of exc and of the
    exceptions before it (the leftovers that a cleanup could not remove;
    exception_notes), joined with '; '."""
    return "[FAIL] " + "; ".join([reason, *exception_notes(exc)])


def interrupted_line(exc, writing):
    """The [FAIL] line of a run that Ctrl+C stopped, with the notes of exc:
    INTERRUPTED_WRITING for a command that writes --output (writing), and
    INTERRUPTED for one that does not, or where a note names a partial file
    under the final name (link_new), which INTERRUPTED_WRITING would
    contradict (final review FC-2)."""
    partial = any(note.startswith(f"the {PARTIAL_FILE} ") for note in exception_notes(exc))
    return fail_line(INTERRUPTED_WRITING if writing and not partial else INTERRUPTED, exc)


def print_fail(line):
    """Print line, the closing [FAIL] line of main or of the lab tool's
    _fail, on stderr after stdout's buffered lines: stdout is flushed
    first, so the [FAIL] line stays last when both streams go to one place.
    A stdout whose flush fails while it has a file descriptor (its reader
    gone) is pointed at the null device, so that the flush at Python's exit
    does not fail again and turn exit 2 into 120; the null device's own
    descriptor is closed again. A None or closed stdout is left alone, as
    that exit skips it. One without a descriptor whose flush fails is left
    too, and that exit fails again; a tool's stdout always has one. Unlike
    the hook's copy of this guard, a second Ctrl+C here is not caught: it
    reaches the tool's _interrupted hook, which flushes again (docs/18
    section 26, WR24; writer review FY-C-1, FY-C-3, FY-T-3, WZ-C-2,
    WZ-D-3)."""
    try:
        if sys.stdout is not None:
            sys.stdout.flush()
    except Exception:
        try:
            stdout = sys.stdout.fileno()  # first: a stream without one opens nothing
            null = os.open(os.devnull, os.O_WRONLY)
            try:
                os.dup2(null, stdout)
            finally:
                os.close(null)
        except Exception:
            pass
    print(line, file=sys.stderr)
