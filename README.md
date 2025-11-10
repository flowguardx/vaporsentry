# VaporSentry

VaporSentry is a lightweight, modular platform for detecting fileless and memory-based threats on Windows. It bundles several detectors and utilities for process inspection, memory analysis, and behavior monitoring.

Quick start
-----------

1. Configure and build (recommended):

```bash
cmake -B build -S .
cmake --build build --config Release
```

2. Run the example (Windows):

```powershell
cd build\src\Release
.\test_example.exe
```

Windows (MSVC)
--------------

Use the Visual Studio Developer prompt or initialize MSVC in PowerShell so the compiler and SDK paths are correct.

Developer prompt (recommended):

```powershell
# Open "x64 Native Tools Command Prompt for VS 2022"
cmake -B build -S . -A x64
cmake --build build --config Release
```

PowerShell with vcvars (alternate):

```powershell
& 'C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvarsall.bat' x64
cmake -B build -S . -A x64
cmake --build build --config Release
```

If you switch generators or target architectures, remove the `build` directory first to clear CMake cache:

```powershell
Remove-Item -Recurse -Force build
```

Linux / macOS
-------------

Use your system toolchain and a Unix generator (example with Ninja):

```bash
cmake -S . -B build -G "Ninja" -DCMAKE_BUILD_TYPE=Release
cmake --build build
```

Key features
------------

- Memory Injection Detector (process hollowing, reflective DLLs, atom bombing heuristics)
- PowerShell Detector (command-line features, entropy, obfuscation, base64 detection)
- Shellcode Detector (signature and heuristic detection)
- Process Behavior Detector (thread/handle/module anomalies)
- AttackSimulator for testing common injection techniques

Project layout
--------------

```
include/vaporsentry/    # public headers
src/vaporsentry/        # sources and example
docs/                   # documentation and usage examples
tests/                  # tests
```

See `docs/USAGE_EXAMPLE.md` for usage details. License: see `LICENSE`.

