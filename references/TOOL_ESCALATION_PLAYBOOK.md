# Tool Escalation & Proportional Instrumentation Playbook

## Overview

A major failure mode of autonomous CTF solvers is **tool spam**—launching heavy, resource-intensive decompilers, full symbolic execution engines, or brute-force fuzzers without lightweight reconnaissance. Conversely, solvers can get trapped in **reconnaissance paralysis**, endlessly running `strings` and `file` commands without advancing into deep semantic analysis.

This playbook establishes a phased, disciplined escalation ladder across all primary CTF domains. Tool escalation is justified **only when the current tier has extracted all observable facts and proven insufficient to answer the next specific hypothesis**.

---

## 1. Domain Escalation Ladders

### Reverse Engineering (Rev)
```
Tier 1: Static Triage (file, strings, checksec, readelf, rabin2)
  │
  ├─► Justification: Architecture identified, sections mapped, strings fingerprinted.
  ▼
Tier 2: Decompilation & Static Slicing (IDA Pro MCP, Ghidra, Binary Ninja)
  │
  ├─► Justification: Complex control flow, non-trivial transformations, custom algorithms.
  ▼
Tier 3: Dynamic Emulation & Debugging (GDB/GEF, QEMU, Unicorn Engine)
  │
  ├─► Justification: Self-modifying code, anti-analysis, runtime key derivation.
  ▼
Tier 4: Symbolic & Constraint Inversion (Z3 Solver, Angr, Triton)
      Justification: Path constraints mathematically formalized with bounded search depth.
```

### Binary Exploitation (Pwn)
```
Tier 1: Mitigation & Binary Recon (checksec, seccomp-tools, ropper)
  │
  ├─► Justification: Mitigations mapped (Canary, NX, PIE, RELRO, Seccomp filters).
  ▼
Tier 2: Protocol & State Modeling (nc interaction, socket parsing, FSM mapping)
  │
  ├─► Justification: Input prompts mapped, state preconditions identified.
  ▼
Tier 3: Instrumented Crash & Primitive Verification (GDB/pwndbg, core dumps)
  │
  ├─► Justification: Offset to RIP/EIP or heap chunk corruption verified under debugger.
  ▼
Tier 4: Precision Exploit Synthesis (pwntools ROP, heap layout orchestration)
      Justification: Primitive (arbitrary write, leak, control flow hijack) fully reproducible.
```

### Forensics & Incident Response
```
Tier 1: Metadata & Header Carving (file, binwalk, exiftool, tshark summary)
  │
  ├─► Justification: Container structure identified, embedded streams located.
  ▼
Tier 2: Stream Extraction & Reassembly (foremost, zsteg, bulk_extractor, wireshark export)
  │
  ├─► Justification: Embedded artifacts separated from container media.
  ▼
Tier 3: Specialized Environment Parsing (Volatility 3, Registry/MFT parsers, EVTX analyzers)
  │
  ├─► Justification: Memory dump or disk image requiring OS-level data structure traversal.
  ▼
Tier 4: Malware & Code Deobfuscation (CyberChef, de4dot, ViperMonkey, script unpackers)
      Justification: Extracted artifact contains encoded script or binary payload.
```

### Cryptography (Crypto)
```
Tier 1: Structure & Primitive Fingerprinting (key length, modulus factorization checks, format)
  │
  ├─► Justification: Asymmetric vs symmetric identified; standard parameters checked.
  ▼
Tier 2: Protocol Invariant & Randomness Auditing (AST inspection, PRNG entropy analysis)
  │
  ├─► Justification: Protocol transcript mapped; seed/nonce generation code isolated.
  ▼
Tier 3: Algebraic & Lattice Reductions (SageMath, LLL, CVP, Coppersmith small roots)
  │
  ├─► Justification: Equation system formulated over finite fields or integer lattices.
  ▼
Tier 4: High-Performance Distributed Search (C++/Rust parallel solver, GPU hash cracking)
      Justification: Search space mathematically bounded to feasibly brute-forceable size (< $2^{40}$).
```

### Web Exploitation (Web)
```
Tier 1: HTTP Surface & Asset Discovery (curl, httpx, burp sitemap, directory triage)
  │
  ├─► Justification: Endpoints, parameter inputs, authentication mechanisms mapped.
  ▼
Tier 2: Client-Side Reversal & Source Code Auditing (DevTools, AST unpackers, AST grep)
  │
  ├─► Justification: Client bundles (WASM, JS) contain hidden routing or validation logic.
  ▼
Tier 3: Stateful Interception & Session Manipulation (custom Python requests, Burp Suite)
  │
  ├─► Justification: Multi-step token exchange, cookie forging, race condition triggering.
  ▼
Tier 4: Asymmetric Protocol / Native Bridge Escalation (WebSocket, GraphQL, RPC endpoints)
      Justification: Web frontend serves as gateway to internal microservices or binary engines.
```

---

## 2. Escalation Anti-Patterns

1. **Premature Symbolic Execution**: Running `angr` on a 10MB statically linked binary with unbounded loops instead of statically reversing the small validation function.
2. **Decompilation Bypass**: Disassembling thousands of lines of assembly when running `strings` or inspecting imports would reveal `system("/bin/sh")` directly.
3. **Blind Payload Spraying**: Sending 50 generic SQL injection payloads without checking if the backend uses an SQL database, NoSQL, or a flat JSON file.
4. **Fuzzing Without Feedback**: Fuzzing a state-machine binary with random bytes without satisfying the initial 4-byte magic header.
