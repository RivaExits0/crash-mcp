"""Tests for the session hardening: bounded inputs, atomic loads, safe gdb use.

These tests do not need a real core dump: they exercise the validation and
resource handling paths with synthetic files.
"""

import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "src"))

import crash_mcp.analyzer as analyzer_mod  # noqa: E402
from crash_mcp.analyzer import CrashAnalyzer, CrashSessionError  # noqa: E402
from crash_mcp.elf_core import ElfCore  # noqa: E402
from crash_mcp.minidump_reader import MinidumpAnalyzer, MinidumpError  # noqa: E402


def _write(tmp_path, name, data=b"\x7fELF"):
    path = tmp_path / name
    path.write_bytes(data)
    return str(path)


# --------------------------------------------------------------------------- #
# Path and size validation
# --------------------------------------------------------------------------- #

def test_load_rejects_nul_in_path(tmp_path):
    a = CrashAnalyzer()
    with pytest.raises(CrashSessionError):
        a.load(str(tmp_path) + "/core\x00.dump")


def test_load_rejects_empty_dump(tmp_path):
    a = CrashAnalyzer()
    empty = _write(tmp_path, "empty.core", b"")
    with pytest.raises(CrashSessionError) as exc:
        a.load(empty)
    assert "empty" in str(exc.value)


def test_load_rejects_oversized_dump(tmp_path, monkeypatch):
    a = CrashAnalyzer()
    dump = _write(tmp_path, "big.core", b"\x7fELF" + b"\x00" * 1024)
    monkeypatch.setattr(analyzer_mod, "MAX_DUMP_BYTES", 16)
    with pytest.raises(CrashSessionError) as exc:
        a.load(dump)
    assert "too large" in str(exc.value)


def test_load_rejects_too_many_binary_paths(tmp_path, monkeypatch):
    a = CrashAnalyzer()
    dump = _write(tmp_path, "core.dump", b"\x7fELF")
    monkeypatch.setattr(analyzer_mod, "MAX_BINARY_PATHS", 2)
    with pytest.raises(CrashSessionError) as exc:
        a.load(dump, binary_paths=["a", "b", "c"])
    assert "too many binary paths" in str(exc.value)


def test_load_rejects_invalid_binary_path(tmp_path):
    a = CrashAnalyzer()
    dump = _write(tmp_path, "core.dump", b"\x7fELF")
    with pytest.raises(CrashSessionError):
        a.load(dump, binary_paths=["bad\x00path"])


def test_load_accepts_single_binary_path_as_string(tmp_path):
    a = CrashAnalyzer()
    dump = _write(tmp_path, "core.dump", b"\x7fELF")
    binary = _write(tmp_path, "prog")
    # The dump itself is not a real core file, so the load must fail while
    # parsing, but the string argument must be accepted as a list.
    with pytest.raises(CrashSessionError):
        a.load(dump, binary_paths=binary)


def test_failed_load_keeps_previous_session(tmp_path, monkeypatch):
    a = CrashAnalyzer()
    good = _write(tmp_path, "good.core", b"\x7fELF" + b"\x00" * 32)
    # Pretend the first load succeeded by installing a stub analyzer.
    class _Stub:
        def summary(self):
            return {"format": "stub"}

        def close(self):
            pass

    a.loaded = _Stub()
    a.path = good
    a.format = "stub"

    with pytest.raises(CrashSessionError):
        a.load(str(tmp_path / "does-not-exist.core"))

    # The previous session must still be usable.
    assert a.format == "stub"
    assert a.path == good


def test_unsupported_format_reports_magic(tmp_path):
    a = CrashAnalyzer()
    dump = _write(tmp_path, "unknown.bin", b"NOPE")
    with pytest.raises(CrashSessionError) as exc:
        a.load(dump)
    assert "unsupported dump format" in str(exc.value)


# --------------------------------------------------------------------------- #
# Memory reads
# --------------------------------------------------------------------------- #

def test_elf_read_memory_rejects_invalid_ranges(tmp_path):
    path = _write(tmp_path, "notcore.so", b"\x7fELF" + b"\x00" * 64)
    core = ElfCore.__new__(ElfCore)
    core._f = open(path, "rb")
    core._loads = []
    try:
        assert core.read_memory(0x1000, 0) == b""
        assert core.read_memory(-1, 4) is None
        assert core.read_memory(0x1000, -4) is None
    finally:
        core._f.close()


def test_minidump_read_memory_rejects_invalid_ranges(tmp_path):
    analyzer = MinidumpAnalyzer.__new__(MinidumpAnalyzer)

    class _Reader:
        def read(self, addr, size):
            return b"\x00" * size

    analyzer.reader = _Reader()
    assert analyzer.read_memory(0x1000, 0) == b""
    assert analyzer.read_memory(-1, 4) is None
    with pytest.raises(MinidumpError):
        analyzer.read_memory(0x1000, 2 * 1024 * 1024)


# --------------------------------------------------------------------------- #
# gdb invocation
# --------------------------------------------------------------------------- #

def test_gdb_command_uses_absolute_paths(tmp_path, monkeypatch):
    core = ElfCore.__new__(ElfCore)
    core.path = "relative-core"
    monkeypatch.setattr(ElfCore, "_find_gdb", lambda self: "/usr/bin/gdb")

    captured = {}

    class _Proc:
        stdout = ""
        stderr = ""
        returncode = 0

    def fake_run(cmd, **kwargs):
        captured["cmd"] = cmd
        return _Proc()

    monkeypatch.setattr("crash_mcp.elf_core.subprocess.run", fake_run)
    core.gdb_backtrace(["-x"], timeout=5)
    cmd = captured["cmd"]
    assert cmd[0].endswith("gdb")
    assert "-x" not in cmd[1:], "a binary name must never be parsed as a gdb option"
    assert any(arg.startswith("/") for arg in cmd), "paths must be absolute"
    assert "set auto-load off" in cmd


def test_gdb_backtrace_reports_failure(tmp_path, monkeypatch):
    core = ElfCore.__new__(ElfCore)
    core.path = str(tmp_path / "core")
    monkeypatch.setattr(ElfCore, "_find_gdb", lambda self: "/usr/bin/gdb")

    def fake_run(cmd, **kwargs):
        raise OSError("boom")

    monkeypatch.setattr("crash_mcp.elf_core.subprocess.run", fake_run)
    result = core.gdb_backtrace([], timeout=5)
    assert result["available"] is True
    assert result["error"]
