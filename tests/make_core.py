"""Build the ELF-core test fixture.

Generates a static crashing binary and captures a real core dump, then
normalizes the kernel-specific core file name to ``tests/core``.

The script is architecture independent: it works on x86_64, aarch64, and
other Linux hosts. The resulting core is used by the pytest suite.
"""

from __future__ import annotations

import glob
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, "crash.c")
BIN = os.path.join(HERE, "crash")
CORE = os.path.join(HERE, "core")

IS_WINDOWS = os.name == "nt" or sys.platform.startswith("win")
IS_LINUX = sys.platform.startswith("linux")


def build() -> str:
    """Compile the crashing helper binary (Linux only)."""
    if not IS_LINUX:
        raise RuntimeError("cannot build on non-Linux (no static ELF support)")
    cc = os.environ.get("CC") or shutil.which("gcc") or shutil.which("cc")
    if not cc:
        raise RuntimeError("no C compiler found (set CC)")
    cmd = [cc, "-O0", "-g", "-static", "-fno-pie", "-no-pie", "-o", BIN, SRC]
    subprocess.run(cmd, check=True)
    return BIN


def _core_candidates() -> list[str]:
    pats = ["core", "core.*", "*.core", "core_dump*"]
    found: list[str] = []
    for pat in pats:
        found.extend(glob.glob(os.path.join(HERE, pat)))
    return sorted(set(f for f in found if os.path.isfile(f)))


def capture_core_via_gdb() -> str | None:
    """Generate a core dump by running the binary under gdb.

    Used as a fallback when the kernel does not write core files directly
    (common on CI runners with restricted core_pattern).
    """
    try:
        subprocess.run(
            [
                "gdb", "-batch", "-nx", "-q",
                "-ex", "set pagination off",
                "-ex", "run",
                "-ex", f"generate-core-file {CORE}",
                "-ex", "quit",
                "--args", BIN,
            ],
            cwd=HERE,
            capture_output=True,
            text=True,
            timeout=60,
        )
    except Exception:
        pass
    return CORE if os.path.exists(CORE) else None


def capture_core() -> str | None:
    """Run the crashing binary and locate (or generate) the core dump.

    On non-Linux platforms, core dump generation is not supported; returns None
    so that callers can fall back gracefully.
    """
    if not IS_LINUX:
        print("core dump capture skipped on non-Linux", file=sys.stderr)
        return None

    for f in _core_candidates():
        os.remove(f)

    def _limits() -> None:
        try:
            import resource
            soft, hard = resource.getrlimit(resource.RLIMIT_CORE)
            # hard may already be RLIM_INFINITY (-1); raise soft to match.
            target = hard if hard != 0 else resource.RLIM_INFINITY
            resource.setrlimit(resource.RLIMIT_CORE, (target, hard))
        except Exception:
            pass

    proc = subprocess.run(
        [BIN],
        cwd=HERE,
        preexec_fn=_limits,
        capture_output=True,
        text=True,
    )
    # A crash is expected: negative return code means it died from a signal.
    if proc.returncode >= 0:
        print(f"warning: crashing binary exited normally ({proc.returncode})", file=sys.stderr)

    candidates = _core_candidates()
    if candidates:
        newest = max(candidates, key=os.path.getmtime)
        if os.path.abspath(newest) != os.path.abspath(CORE):
            shutil.copyfile(newest, CORE)
        return CORE

    # Fallback: generate core via gdb (works when kernel restricts core files).
    print("direct core capture failed; trying gdb generate-core-file", file=sys.stderr)
    return capture_core_via_gdb()


def ensure() -> str | None:
    """Build the binary and core dump if they are missing.

    This is a best-effort helper for the test suite: any build or capture
    failure is reported on stderr and returns ``None`` so callers can skip
    core-dependent tests instead of failing the whole session.  The explicit
    ``make core`` path still calls :func:`build`/:func:`capture_core` directly
    and fails loudly when the fixture cannot be produced.
    """
    if not IS_LINUX:
        return CORE if _is_core_fixture(CORE) else None
    try:
        if not os.path.exists(BIN):
            build()
        if not _is_core_fixture(CORE):
            if os.path.exists(CORE):
                os.remove(CORE)
            return capture_core()
    except Exception as exc:  # noqa: BLE001 - fixture setup must never abort pytest
        print(f"warning: could not prepare ELF core fixture: {exc}", file=sys.stderr)
        return None
    return CORE


def _is_core_fixture(path: str) -> bool:
    """Return whether a cached fixture parses as an ELF core file."""
    try:
        from elftools.elf.elffile import ELFFile

        with open(path, "rb") as f:
            return ELFFile(f).header.e_type == "ET_CORE"
    except Exception:  # noqa: BLE001 - fixture validation must never abort pytest
        return False


def main() -> int:
    if IS_WINDOWS:
        print("core dump generation skipped on Windows", file=sys.stderr)
        return 0
    build()
    core = capture_core()
    if core is None:
        print("error: no core dump produced", file=sys.stderr)
        return 1
    print(f"core dump: {core} ({os.path.getsize(core)} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
