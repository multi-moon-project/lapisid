"""Run a tool as __main__ with one simulated Ctrl+C at a chosen point, for
the tests of the tools' _interrupted hook (docs/18 section 26, WR22). A
helper of tests/unit, not a test (unittest collects test*.py only); the
tests give it synthetic input only, and the lab tool --help only.

    python -I interrupt_probe.py [OPTION ...] POINT TOOL [ARGUMENT ...]

POINT is one of:
  none                no interrupt;
  import:MODULE       as the code of module MODULE starts (the tool loads);
  call:FUNCTION       as the first Python function named FUNCTION starts;
  creturn:FUNCTION.C  as the first C function named C that FUNCTION calls
                      returns (creturn:main.print: once main printed a line);
  error:FUNCTION      the first call of FUNCTION raises RuntimeError
                      instead: an error that is not an interrupt.

OPTION, set up before the tool starts (fix review FX-C-2, FX-C-3, FX-T-6;
writer review FY-C-2, FY-T-1):
  --stdout-none          sys.stdout is None, as when Python starts without
                         a stdout;
  --flush-interrupts     the hook's flush of sys.stdout raises
                         KeyboardInterrupt: a second Ctrl+C, in the hook;
  --fileno-interrupts    the hook's flush of sys.stdout raises OSError
                         (EINVAL, as a flush with a line buffered gives when
                         the reader is gone), and the fileno() that follows
                         raises KeyboardInterrupt. A real flush with nothing
                         buffered does not fail, even with the reader gone,
                         so a run that should show what Python's exit then
                         does needs a line buffered and the reader gone
                         (writer review WZ-T-1);
  --notes-interrupt      lapisid_files.fail_line raises KeyboardInterrupt
                         when the hook calls it: a second Ctrl+C while the
                         hook reads the notes;
  --print-interrupts     sys.stderr.write raises KeyboardInterrupt when the
                         hook prints its line: a second Ctrl+C in the print;
  --noted-failure NAME   lapisid_files.NAME raises an OSError (ENOSPC)
                         with the note of a temporary file left behind,
                         as write_new_file reports a failed cleanup.

Each fault in the hook fires once, when the hook (_interrupted) is anywhere
on the stack, so a helper that the hook calls cannot move the call out of
its reach. A fault that never fired is reported on stderr as the probe
ends ("interrupt_probe: OPTION did not fire"), so that a test of the exact
stderr fails instead of passing without it (writer review FY-T-2).

The interrupt is SIGINT raised in this process (signal.raise_signal). Its
handler raises KeyboardInterrupt at once, inside this probe's profile
function, so the interrupt comes at the event's own point: a function's
start or a C call's return, where CPython also raises the KeyboardInterrupt
of a real Ctrl+C. Python's handler is installed first, since a parent that
ignores SIGINT leaves none (fix review FX-T-10). The tool runs through
runpy as __main__, so the hook it installs decides how the run ends.
"""
import atexit
import errno
import os
import runpy
import signal
import sys
from pathlib import Path

KINDS = ("none", "import", "call", "creturn", "error")
LEFTOVER_NOTE = "the temporary file .lapisid-0.tmp could not be removed; delete it"


def in_hook():
    """Whether the tool's hook (_interrupted) is on the stack, at any depth
    (writer review FY-T-2). Python's own calls, such as its flush before
    the hook or at the exit, find no such frame."""
    frame = sys._getframe(1)
    while frame is not None:
        if frame.f_code.co_name == "_interrupted":
            return True
        frame = frame.f_back
    return False


class Fault:
    """One fault inside the hook, named by its option: it fires once, and
    one that never fired is reported on stderr as the probe ends."""

    def __init__(self, option):
        self.option = option
        self.armed = True
        atexit.register(self.report)

    def due(self):
        if self.armed and in_hook():
            self.armed = False
            return True
        return False

    def report(self):
        if self.armed:
            os.write(2, f"interrupt_probe: {self.option} did not fire\n".encode("ascii"))


class Stream:
    """sys.stdout or sys.stderr with a fault in the hook: KeyboardInterrupt
    from flush (--flush-interrupts) or from write (--print-interrupts), or
    OSError from flush and then KeyboardInterrupt from fileno
    (--fileno-interrupts). Everything else passes through."""

    def __init__(self, stream, fault):
        self.stream = stream
        self.fault = fault

    def write(self, text):
        if self.fault.option == "--print-interrupts" and self.fault.due():
            raise KeyboardInterrupt
        return self.stream.write(text)

    def flush(self):
        if self.fault.option == "--flush-interrupts" and self.fault.due():
            raise KeyboardInterrupt
        if self.fault.option == "--fileno-interrupts" and self.fault.armed and in_hook():
            raise OSError(errno.EINVAL, "Invalid argument (simulated)")
        return self.stream.flush()

    def fileno(self):
        if self.fault.option == "--fileno-interrupts" and self.fault.due():
            raise KeyboardInterrupt
        return self.stream.fileno()

    def __getattr__(self, name):
        return getattr(self.stream, name)


def interrupting(function, fault):
    """function, but raising KeyboardInterrupt once when the hook calls it
    (--notes-interrupt)."""
    def wrapper(*arguments, **keywords):
        if fault.due():
            raise KeyboardInterrupt
        return function(*arguments, **keywords)
    return wrapper


def noted_failure(*arguments, **keywords):
    error = OSError(errno.ENOSPC, "No space left on device (simulated)")
    error.add_note(LEFTOVER_NOTE)
    raise error


def main():
    arguments = sys.argv[1:]
    options = []
    while arguments and arguments[0].startswith("--"):
        option = arguments.pop(0)
        if option == "--noted-failure":
            options.append((option, arguments.pop(0)))
        elif option in ("--stdout-none", "--flush-interrupts", "--fileno-interrupts", "--notes-interrupt",
                        "--print-interrupts"):
            options.append((option, None))
        else:
            raise SystemExit(f"interrupt_probe: unknown option {option}")
    point, tool, *arguments = arguments
    kind, _, name = point.partition(":")
    caller, _, callee = name.partition(".")
    if kind not in KINDS or (kind == "creturn") != bool(callee):
        raise SystemExit(f"interrupt_probe: unknown point {point}")

    def profile(frame, event, arg):
        code = frame.f_code
        if kind == "import":
            hit = event == "call" and code.co_name == "<module>" and frame.f_globals.get("__name__") == name
        elif kind == "creturn":
            hit = (event == "c_return" and code.co_name == caller
                   and getattr(arg, "__name__", None) == callee)
        else:
            hit = event == "call" and code.co_name == name
        if not hit:
            return
        sys.setprofile(None)
        if kind == "error":
            raise RuntimeError("simulated error, not an interrupt")
        signal.raise_signal(signal.SIGINT)

    signal.signal(signal.SIGINT, signal.default_int_handler)
    for option, value in options:
        if option == "--stdout-none":
            sys.stdout = None
        elif option in ("--flush-interrupts", "--fileno-interrupts"):
            sys.stdout = Stream(sys.stdout, Fault(option))
        elif option == "--print-interrupts":
            sys.stderr = Stream(sys.stderr, Fault(option))
        else:
            sys.path.insert(0, str(Path(tool).resolve().parent))
            import lapisid_files
            if option == "--notes-interrupt":
                lapisid_files.fail_line = interrupting(lapisid_files.fail_line, Fault(option))
            else:
                getattr(lapisid_files, value)  # an unknown name ends the probe here
                setattr(lapisid_files, value, noted_failure)
    sys.argv = [tool, *arguments]
    if kind != "none":
        sys.setprofile(profile)
    runpy.run_path(tool, run_name="__main__")


if __name__ == "__main__":
    main()
