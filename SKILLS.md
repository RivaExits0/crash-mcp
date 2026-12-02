# AI Usage Guide for crash-mcp

This file explains how an AI agent should analyze ELF cores and Windows minidumps with `crash-mcp`, select the correct tool, handle sensitive crash data, and report limitations.

## 1. Mission

`crash-mcp` inspects native crash dumps without executing them. It can report crash summaries, architecture, threads, stacks, modules, registers/exceptions, disassembly, and comparisons between dumps.

An APK, DEX, ordinary ELF executable, logcat text file, or Java exception is not a crash dump. An APK begins with ZIP magic (`PK\\x03\\x04`), so `crash_load` rejecting it is expected.

## 2. First decision

- Use `crash-mcp` for a real ELF core or Windows minidump.
- Use Henry or Forge for APK metadata, SDK, permissions, components, or ABI analysis.
- If the input is only a text logcat/tombstone, use an appropriate log parser or Forge diagnosis; do not pass it as a dump.
- Use emu-mcp for native `.so` function emulation and patchlens for PE build comparison.

## 3. Safe startup workflow

1. Treat the dump as authorized but sensitive data.
2. Record the hash and size; do not upload dumps to public services.
3. Identify matching executables, binary paths, and symbol files.
4. Call `crash_load(dump_path, binary_paths, symbols_path)`.
5. Verify the parsed format and architecture.
6. Call `crash_summary` for the faulting thread, crash address, signal/exception, and modules.
7. Call `crash_threads(limit, offset)` and paginate as needed.
8. Call `crash_stack(thread_id, limit, offset)` for the relevant thread.
9. Call `crash_disassemble(address, before, after)` only around a meaningful loaded address.
10. Use `crash_compare(dump_path_a, dump_path_b)` for two dumps and verify that format and architecture are comparable.

Never execute the dump or replay code from it. If GDB is used for batch/static symbolization, do not describe that as runtime replay.

## 4. Tool rules

### `crash_load`

There is one active session. A new dump should replace the old one only after successful parsing. Unsupported format, bad magic, and size-limit errors are input/type problems; do not fix them by changing the extension.

`binary_paths` is for matching executables/modules and symbols. Do not add APKs, ZIPs, unrelated libraries, or random files. `symbols_path` must match the dump’s binary.

### `crash_summary`

Use it as the basis for the report. If no crash address is available, do not call disassembly at a guessed address.

### `crash_threads` and `crash_stack`

Use pagination fields. Thread ids must come from the actual dump. If frames are missing, report parser/symbol limitations; never fabricate stack frames.

### `crash_disassemble`

Call it only around a meaningful address present in loaded dump memory. Keep windows small and state when the result is raw instruction text without symbols.

### `crash_compare`

Compare format, architecture, signal/address, thread count, and module count. A difference is evidence for a hypothesis, not a proven root cause. Cross-format comparison is limited.

## 5. Format rejection

If you receive `CrashSessionError: unsupported dump format (magic=b'PK\\x03\\x04')`, this is not a crash-mcp bug; the APK/ZIP was correctly rejected. If the user wants Android crash analysis, ask for a logcat/tombstone/core file or route APK metadata work to Henry/Forge.

Distinguish an ordinary ELF executable from an ELF core. The `ELF` magic alone does not prove that the file is a core; use the parser and file structure together.

## 6. Sensitive data and security

Crash dumps may contain memory, tokens, paths, user data, and stack contents. Do not repeat secrets or personal data unnecessarily. Do not copy or publish dumps without authorization.

Do not turn crash analysis into anti-cheat/DRM bypass instructions. Provide observed crash facts and defensive debugging hypotheses only.

## 7. Troubleshooting

- **Unsupported format:** inspect magic and file type; route APK/ordinary ELF/text logs elsewhere.
- **Core parse failure:** check completeness, architecture, and matching binary.
- **No symbols:** verify `binary_paths` and `symbols_path`; do not report addresses as definite function names.
- **Empty stack:** check thread id, dump memory, and GDB/frame-pointer availability.
- **Size/path limit:** do not increase limits casually; require user authorization and resource review.

## 8. Tests and quality checks

After code changes, run:

```bash
pytest -q
ruff check src tests
mypy src
```

Linux core fixture tests may use an intentionally crashing test fixture; do not confuse it with a production dump. Minidump tests may be mocked. Preserve regression tests for APK/ZIP, ordinary ELF, and corrupt-magic rejection behavior.

## 9. Report standard

Include dump hash/path, format, architecture, signal/exception, faulting thread, crash address, modules, stack/disassembly, symbol status, confidence, and limitations. Separate “a crash was observed” from “the root cause was proven.” State explicitly when no runtime replay occurred.
