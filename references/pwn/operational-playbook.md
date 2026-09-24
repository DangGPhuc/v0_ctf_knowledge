# Pwn Category Operational Playbook (SOP)

This document defines the standard operating procedure for binary exploitation (pwn) CTF challenges.

---

## 1. Core Operating Principle

```text
PRIMITIVE IDENTIFICATION PRECEDES EXPLOIT CHAINS
LOCAL REPRODUCIBILITY PRECEDES REMOTE SPRAYING
v0 OWNS VERIFICATION
```

Never blindly spray shellcode or ROP gadgets without identifying the primitive, memory layout, and active mitigations.

---

## 2. Reconnaissance & Discriminating Checks Order

Always execute checks in strict order:

```text
Static Binary Triage (file, checksec, strings, readelf -l)
    ↓
Mitigation Fingerprinting (Arch, RELRO, Stack Canary, NX, PIE)
    ↓
Primitive Identification (Stack Buffer Overflow, Format String, Heap UAF/Double Free, Integer Overflow)
    ↓
Offset & Layout Calculation (GDB/GEF pattern create/search, crash address)
    ↓
Primitive Proof-of-Concept (Control RIP / Leak Pointer)
    ↓
Exploit Chain Construction (Ret2win, Ret2libc, ROP, SROP, Heap Chunk Overlap)
    ↓
Local Reproduction under Challenge Libc / Docker
    ↓
Remote Execution & Verification
```

### Mitigations & Route Matrix

| Mitigations Matrix | Cheap Check / Observation | Exploitation Route | Escalation / Pivot |
| :--- | :--- | :--- | :--- |
| **No Canary, No PIE, NX Enabled** | Overflow reaches saved RIP directly | Ret2win (if win func exists) or Ret2plt/Ret2libc (leak libc via GOT) | Build standard ROP chain |
| **Canary Enabled, No PIE** | Stack leak or format string before overflow | Leak canary via `%p` or partial buffer overwrite; preserve canary | One-byte canary brute-force (forking server only) |
| **PIE Enabled, Full RELRO** | Code addresses randomized, GOT read-only | Leak PIE base + libc base via format string or uninitialized stack | Overwrite `__libc_start_main` return address or TLS storage |
| **Format String Vulnerability** | `printf(user_buf)` without `%s` specifier | Direct parameter index `%p` leak; `%hn` / `%n` arbitrary memory write | Target saved RIP on stack or function pointer table |
| **Heap: Glibc 2.27 - 2.31** | UAF, double free, heap buffer overflow | Tcache poisoning (single linked list, no pointer mangling in $\le 2.31$) | Tcache dup $\to$ arbitrary write $\to$ `__free_hook` overwrite |
| **Heap: Glibc 2.32+ (Safe Linking)** | Pointer mangling `P' = (L >> 12) ^ P` | Leak heap base to unmangle pointer $\to$ tcache poisoning | Fastbin reverse, House of Apple, FSOP (`_IO_FILE` structure) |

---

## 3. Hypothesis Generation & Pruning Protocol

1. **Verify Crash Type Locally**:
   - Run under GDB: does input corrupt saved RIP, RBP, or a heap pointer?
   - If buffer overflow does not trigger SIGSEGV at expected length, check for early termination (`strlen`, `\x00` byte check, `exit(0)`).
2. **Prune Incompatible Routes**:
   - If `Full RELRO` is present, immediately prune GOT overwrite hypotheses.
   - If `Canary` is intact and cannot be leaked or bypassed, immediately reject direct linear stack overflow.
3. **Verify Libc Environment**:
   - Use `pwninit` or patchelf to bind the exact challenge `libc.so.6` and `ld-linux.so.2`. Never rely on host libc offsets.

---

## 4. Local Verification Standard

- The exploit MUST succeed reliably locally against the patched binary before interacting with the remote target.
- For remote execution, configure deterministic timeouts and handle remote banner buffering cleanly.

---

## 5. Failure Modes & Recovery Actions

| Failure Mode | Diagnosis | Recovery Action |
| :--- | :--- | :--- |
| **SIGSEGV at `movaps` instruction** | 64-bit Ubuntu GLIBC requires stack to be 16-byte aligned before `system()` or `do_system()`. | Insert an extra `ret` gadget in the ROP chain to realign RSP by 8 bytes. |
| **Null Byte Truncation** | Payload cut off before target offset due to `strcpy`, `sprintf`, or `scanf("%s")`. | Use gadgets and addresses without null bytes or use integer/bitwise operations to construct values. |
| **Wrong Libc Offset** | Libc base calculation yields misaligned address (not ending in `000`). | Verify symbol name in leaked GOT entry; check libc database (`libc.rip`) for exact build hash. |
| **Safe Linking Unmangling Failure** | Pointer write in Glibc 2.32+ crashes heap allocator. | Ensure heap base is leaked: `mangled = (heap_leak >> 12) ^ target_addr`. |

---

## 6. Anti-Patterns to Avoid

- **Blind ROP Spraying**: Pasting canned ROP chains without verifying gadget availability with `ROPgadget` or `ropper`.
- **Ignoring Stack Alignment**: Forgetting the `movaps` alignment rule in 64-bit binaries.
- **Unbuffered Remote I/O**: Using fixed `time.sleep()` calls instead of `recvuntil()` for synchronization.
