# Tnsyr

Browser-native PE runtime. Runs Windows x64 executables in JavaScript with no plugins, extensions, or server-side components.

**This is a security research tool.** It exists to study how PE binaries interact with their execution environment — what they read, what they call, how they behave — without needing a Windows machine or a sandbox VM. It is not a production execution environment.

## What it does

Tnsyr parses PE64 binaries, resolves imports, applies relocations, and interprets x86-64 instructions in a JavaScript execution loop. Win32 API calls are intercepted and handled by a reimplemented API surface that returns plausible responses.

The runtime includes:

- PE parser with full section, import, and relocation handling
- x86-64 instruction interpreter
- ~580 Win32 API and CRT function implementations (kernel32, user32, advapi32, ntdll, msvcrt, etc.)
- Virtual filesystem with standard Windows directory structure
- Win32 GUI emulation with two backends (canvas-based and HTML5 DOM-based)
- Registry emulation with common key stubs
- Veriduct keymap integration for reconstructing format-destroyed files

## Usage

Serve the directory with any static HTTP server and open `index.html`:

```bash
python -m http.server 8080
# or
npx serve .
```

Drop a PE64 executable onto the interface or use the file picker. The runtime will parse, load, and begin interpreting.

The console output shows every API call, memory operation, and instruction trace. The GUI panel renders any windows the program creates.

## Architecture

| File | Purpose |
|------|---------|
| `tnsyr-engine.js` | PE parser, x86-64 interpreter, Win32 API layer (~19k lines) |
| `virtual-fs.js` | In-memory Windows filesystem emulation |
| `win32-gui.js` | Canvas-based Win32 GUI rendering |
| `win32-gui-html5.js` | HTML5 DOM-based Win32 GUI rendering |
| `veriduct-lib.js` | Veriduct Prime keymap parser for file reconstruction |
| `fzstd.js` | Zstandard decompression (third-party, MIT) |
| `sql-wasm.js` / `sql-wasm.wasm` | SQLite via Emscripten (third-party, MIT) |
| `index.html` | UI shell |

## Limitations

This is a research interpreter, not a full emulator. Known constraints:

- x86-64 instruction coverage is partial — complex SSE/AVX, some system instructions, and self-modifying code patterns are not handled
- Win32 API implementations return plausible stubs, not full behavioral fidelity
- No networking (Winsock calls are stubbed)
- No threading (thread APIs return success but execute synchronously)
- GUI rendering approximates Win32 appearance, not pixel-perfect reproduction
- Performance is orders of magnitude slower than native execution

## Third-party components

See `THIRD-PARTY-LICENSES` for details. Both bundled libraries (fzstd, sql.js) are MIT licensed.

## License

MIT — see `LICENSE`.
