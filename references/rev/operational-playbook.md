# Reverse Engineering Category Operational Playbook (SOP)

This document defines the standard operating procedure for reverse engineering (rev) CTF challenges.

---

## 1. Core Operating Principle

```text
STATIC RECONNAISSANCE IDENTIFIES THE RUNTIME
DYNAMIC TRACING EXTRACTS THE ALGORITHMIC CORE
SYMBOLIC/FORMAL SOLVER INVERTS THE CONSTRAINTS
v0 OWNS VERIFICATION
```

Do not manually trace obfuscated instructions line-by-line before determining the architecture, runtime environment, and cryptographic or constraint structure.

---

## 2. Reconnaissance & Discriminating Checks Order

Always execute checks in strict order:

```text
File Identification (file, readelf, rabin2 -I)
    ↓
Runtime / Language Classification (Native ELF/PE, Go, Rust, Java/APK, .NET, Python bytecode, WASM, LLVM IR)
    ↓
Packer / Anti-Analysis Check (UPX, ptrace, IsDebuggerPresent, timing checks)
    ↓
Static Triage (strings, symbols, imports, crypto constants via findcrypt/yara)
    ↓
Dynamic Triage & Tracing (ltrace, strace, Frida, GDB/QEMU, IDA MCP)
    ↓
Algorithmic Inversion (Direct reverse math, Z3 SMT constraint solving, Angr symbolic execution)
    ↓
Candidate Replay & Verification against Local Binary
```

### Runtime & Language Matrix

| Runtime / Artifact | Cheap Discriminating Check | Tool Route | Primary Inversion Method |
| :--- | :--- | :--- | :--- |
| **Native C / C++ ELF/PE** | Standard ELF/PE headers, libc imports | IDA Pro / Ghidra / Binary Ninja | Decompile `main`, extract validation logic, invert bitwise transforms |
| **Android APK** | `.apk` zip container with `classes.dex`, `lib/` | `jadx-gui`, `apktool` | Inspect Java logic; identify JNI native library calls (`.so`) |
| **Go Binary** | Large stripped ELF, runtime package strings | IDA Go plugins, GoReSym | Recover function names and type definitions; analyze goroutines |
| **Rust Binary** | `core::panicking`, mangled symbols | Ghidra/IDA with demangler | Trace `match` blocks and iterators; focus on algorithmic logic |
| **Python Bytecode** | `.pyc` magic header, PyInstaller archive | `pycdc`, `uncompyle6`, `pyinstxtractor` | Decompile AST, extract bytecode instructions |
| **.NET Executable** | PE with CLR metadata | `dnSpy`, `ILSpy` | Clean C# decompilation; inspect classes and resources |
| **WASM / WebAssembly** | `\x00asm` magic bytes | `wasm2wat`, `wabt` | Convert to WebAssembly text format; trace stack operations |
| **LLVM Bitcode** | `BC\xc0\xde` magic bytes or `.bc` extension | `llvm-dis` | Disassemble to human-readable LLVM IR (`.ll`); inspect SSA registers |
| **ARM NEON / SIMD** | Vector registers `q0-q15`, `v0-v31`, `veor`, `vadd` | IDA Pro ARM64 / Ghidra | Map vector permutation/shuffle masks (`vqtbl1_s8`); emulate SIMD ops |

---

## 3. Hypothesis Generation & Pruning Protocol

1. **Verify if Known Algorithm / Standard Cipher**:
   - Check for S-boxes, CRC polynomials, SHA constants, or TEA/XTEA rounds.
   - If standard crypto constants match, do NOT write a custom Z3 solver—extract key/IV and use standard library decryption.
2. **Evaluate Symbolic Inversion Feasibility**:
   - If validation is pure bitwise arithmetic and branchless, formulate as Z3 BitVec constraints.
   - If validation contains one-way hashes or non-invertible loops ($> 1000$ iterations), Z3 will time out—pivot to algebraic reduction, meet-in-the-middle, or side-channel leakage.

---

## 4. Local Verification Standard

- Candidate flag/key MUST be passed directly into the binary's stdin, arguments, or verification routine.
- Assert that the binary prints the success message (e.g. "Correct!", "Success", exit code 0).

---

## 5. Failure Modes & Recovery Actions

| Failure Mode | Diagnosis | Recovery Action |
| :--- | :--- | :--- |
| **Stripped Binary Confusion** | No symbol names; library functions mistaken for challenge logic. | Identify library functions by tracing syscalls or signature scanning (FLIRT). |
| **Anti-Debugging Trap** | Binary exits or crashes under GDB (`ptrace(PTRACE_TRACEME)`). | Patch `ptrace` return value in GDB or binary, or use `LD_PRELOAD` stub. |
| **SIMD / Vector Instruction Misinterpretation** | ARM NEON `vqtbl1` or AVX `vpshufb` produces unexpected values. | Check vector lane order (little-endian byte indexing in SIMD registers). |
| **Z3 Solver Hangs (Timeout)** | Non-linear multiplication or excessive search space. | Add known character constraints (e.g. printable ASCII `[32, 126]`, flag format prefix). |

---

## 6. Anti-Patterns to Avoid

- **Brute-Forcing Hashes**: Trying to brute-force a 256-bit hash instead of reversing the input space or dictionary.
- **Ignoring String Cross-References**: Analyzing obscure functions before checking xrefs to success/failure strings.
- **Overcomplicating Esoteric Runtimes**: Writing custom emulators when decompilers exist (`jadx`, `dnSpy`, `llvm-dis`).
