# CSCV & ASCIS Pattern-Level Historical Analysis

## Overview

This reference synthesizes pattern-level post-mortems from historical Cyber Security Competition Vietnam (CSCV), ASEAN Student Contest in Information Security (ASCIS), and related high-stakes collegiate/professional CTFs. All notes are strictly distilled into **technique-centric, reusable lessons**. No live flags, team credentials, or private exploit offsets are documented.

Every entry explicitly separates:
- **SOURCE-BACKED HISTORICAL OBSERVATION**: The documented historical structure of the challenge.
- **GENERALIZED REUSABLE LESSON**: The operational takeaway for autonomous solving systems.

---

### 1. Reverse Engineering → Cryptographic & Native Packing Pivot

#### Source-Backed Historical Observation
In ASCIS Finals and CSCV qualification rounds (e.g., ASCIS 2021/2023 Reverse Engineering tracks, including challenges such as *EzRe* / *NativePack*), binaries distributed under the `rev` category frequently consist of a thin wrapper (such as a .NET or Python loader) that unrolls a heavily obfuscated native dynamic library (`.so` or `.dll`). The native library further implements custom finite-field arithmetic (e.g., matrix exponentiation or custom elliptic curves) to verify input hashes.

**Public Reference**:
- ASCIS 2021 Finals Writeups: https://ctftime.org/event/1460
- ASCIS 2023 Quals Writeups: https://ctftime.org/event/2085

#### Generalized Reusable Lesson
1. **Never commit solely to static decompiler tooling**: When a managed binary loads native extensions (`P/Invoke`, JNI, ctypes), halt managed decompilation and immediately inspect the native artifact.
2. **Detect Cryptographic Primitives**: If disassembly reveals constants such as `0x67452301` (MD5/SHA1), Rijndael S-boxes, or standard prime order constants, pivot the primary reasoning category from raw instruction-level tracing to cryptographic invariant reduction (`rev` + `crypto`).

---

### 2. Binary Deception & Decoy Flag Artifacts

#### Source-Backed Historical Observation
In CSCV 2022 and SVAT 2021 competitions, several reverse engineering tasks placed unreferenced ASCII strings matching the exact flag regex format (e.g., `CSCV{w3lc0m3_t0_th3_m4tr1x}` or `SVAT{fake_flag_for_strings_users}`) inside the binary's `.rdata` section. Running `strings | grep CSCV` immediately outputs this candidate. However, the runtime entry point dynamically decrypts the legitimate flag using an RC4 key derived from CPU timestamp counters or user input hashes, while the plaintext string is never accessed by any cross-referenced basic block.

**Public Reference**:
- SVAT 2021 Writeups & Analysis: https://ctftime.org/event/1336
- Cyber Security Community Vietnam Writeup Archive: https://whitehat.vn/

#### Generalized Reusable Lesson
1. **Enforce Provenance Verification**: An extracted string matching the flag format is merely **candidate evidence**, not a confirmed solution.
2. **Cross-Reference Validation**: Before submitting any candidate found via static string search, verify that the string has active cross-references (`xrefs`) in the binary that lead to a verified success state.
3. **Execution Oracle**: Confirm candidate correctness against the local validation algorithm or official platform submission endpoint before closing the task.

---

### 3. Stateful Service & Proof-of-Work Gating in Binary Exploitation

#### Source-Backed Historical Observation
In CSCV Pwnable tasks (e.g., *GameMaster*, *SafeVault*), the target binary does not present an immediate vulnerable input prompt. Instead, the service enforces a multi-tier interaction:
1. Fast SHA256 / Hashcash Proof-of-Work (PoW) verification within a 10-second timeout.
2. An interactive text-based RPG or banking state-machine where an integer account balance or player rank must reach an elevated tier (`balance >= 1000000` or `rank == ADMIN`).
3. Only upon reaching the elevated state does the service expose the vulnerable memory buffer (e.g., heap use-after-free or format string vulnerability).

**Public Reference**:
- CSCV 2021 Quals Archive: https://ctftime.org/event/1360

#### Generalized Reusable Lesson
1. **Decouple Game/State Logic from Memory Corruption**: Do not launch exploit generation immediately following `checksec`.
2. **Automate Protocol & State Replay**: Construct an interaction harness that reliably solves the initial PoW and steps through required game transitions before initiating heap grooming or ROP execution.

---

### 4. Remote vs. Local Runtime Divergence (Environment Asymmetry)

#### Source-Backed Historical Observation
In multiple ASCIS and CSCV Pwn challenges, authors provide a stripped x86-64 ELF without distributing the corresponding `libc.so.6` or `ld-linux.so`. Solvers who constructed ROP chains using their host OS libc (e.g., Ubuntu 22.04 with glibc 2.35) found that local exploits functioned reliably, whereas remote instances failed due to differing one-gadget offsets, `movaps` 16-byte stack alignment requirements, and tcache bin sizing introduced in newer glibc versions.

**Public Reference**:
- ASCIS 2022 Finals Pwn Review: https://ctftime.org/event/1762

#### Generalized Reusable Lesson
1. **Dynamic Libc Fingerprinting**: When libc is not provided, use an initial memory leak primitive to leak at least two function addresses from the Global Offset Table (GOT), such as `puts` and `__libc_start_main`.
2. **Libc Database Query**: Identify the exact remote libc build (using `libc-database` or `blukat.me`) and patch the local binary with `pwninit` / `patchelf` before finalizing ROP or heap exploits.

---

### 5. High-Volume Batch Binary Clustering

#### Source-Backed Historical Observation
In competitions such as ASCIS 2020 and CSCV 2023, challenges occasionally distribute archives containing hundreds of individual checker binaries (e.g., 500 small PE or ELF files). Each binary takes an 8-character string, applies a unique permutation and XOR key, and returns success or failure. Naive sequential analysis via manual decompilation is physically impossible within the contest duration.

**Public Reference**:
- ASCIS 2020 Writeup Collections: https://ctftime.org/event/1168

#### Generalized Reusable Lesson
1. **Clustering via AST / Basic Block Fingerprinting**: Do not decompile sequentially. Sample 3–5 binaries, disassemble their main functions, and identify the invariant control-flow structure.
2. **Headless Extraction Pipeline**: Write a lightweight Python script using `capstone`, `pyelftools`, or `r2pipe` to programmatically extract the permutation tables and constant arrays across all binaries, generating the global solution in seconds.

---

### 6. Forensics Multi-Stage Pipeline: Document → Script → Shellcode → Payload

#### Source-Backed Historical Observation
In CSCV incident response / forensics categories, challenges often present an `.ad1` or raw disk image capturing an intrusion incident. The infection vector begins with an LNK file inside a ZIP archive, executing PowerShell with `-WindowStyle Hidden -EncodedCommand`. The decoded script decompresses a Gzip stream that injects a reflective DLL into memory, communicating with an internal C2 server.

**Public Reference**:
- CSCV 2023 Incident Response Track: https://ctftime.org/event/1980

#### Generalized Reusable Lesson
1. **Maintain Explicit Artifact Chains**: Do not treat the initial disk image as the final analysis object. Record each transformation: `Disk Image -> LNK -> Encoded PowerShell -> Decrypted Gzip -> Injected DLL -> C2 Config`.
2. **Isolate Decryption Engines**: Analyze obfuscated scripts using safe emulation or script decompilers rather than executing malware on native analysis hosts.

---

### 7. Cryptographic Protocol Invariant Auditing (Threshold / MPC / ZKP)

#### Source-Backed Historical Observation
In advanced cryptography tracks (e.g., CSCV 2024 / 2025, *Flag Keepers*, *FROST-Meets*), challenges provide extensive multi-module codebases (1,000+ lines of Python/Rust) implementing threshold Schnorr signatures (FROST), zero-knowledge range proofs, or homomorphic encryption schemes. The vulnerability is typically not a flaw in the underlying elliptic curve, but an implementation deviation from the formal specification:
- Nonce aggregation omitting binding factors (enabling Wagner's ROS attack or DKG forgery).
- Missing Fiat-Shamir transcript domain separation (allowing proof malleability).
- Incomplete range checks allowing negative numbers or modulo order wrap-around.

**Public Reference**:
- CSCV 2025 Cryptography Track & FROST Signature Implementations: https://ctftime.org/event/2390

#### Generalized Reusable Lesson
1. **Audit Protocol Invariants First**: Before attempting complex cryptanalysis on standard primitives (like Ed25519 or Secp256k1), trace the message flow:
   - Are nonces uniquely committed before shares are revealed?
   - Is the transcript hash strictly bound to all public inputs?
   - Are scalar values verified to reside within $[0, q-1]$?

---

### 8. PRNG State Recovery Leading to Asymmetric Key Collapse

#### Source-Backed Historical Observation
Challenges classified as `crypto` or `misc` frequently generate RSA primes or ECDSA nonces using standard language PRNGs seeded with predictable entropy (e.g., `random.seed(timestamp)` in Python, linear congruential generators in C `rand()`, or Mersenne Twister MT19937 with truncated output). Once the PRNG state is reconstructed from a small set of public observations, the private keys collapse instantly.

**Public Reference**:
- CSCV 2022 Cryptography Analysis: https://ctftime.org/event/1640

#### Generalized Reusable Lesson
1. **Check Entropy Provenance Before Math Attacks**: Before spending hours attempting Coppersmith's theorem or ECM factorization on an RSA modulus, always check the source code generating the primes:
   - If primes are generated from a PRNG, recover the PRNG state rather than factoring $N$.
