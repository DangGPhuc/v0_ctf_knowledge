# CSCV & ASCIS Pattern-Level Historical Analysis

## Overview

This reference synthesizes pattern-level analysis from regional student and professional competitions in Southeast Asia, specifically tracing the historical lineage of **SVATTT** (Sinh viên với An toàn thông tin), **ASCIS** (ASEAN Student Contest in Information Security), **ASEAN Cyber Shield** (ACS), and recent CSCV events. All notes are strictly distilled into **technique-centric, reusable lessons**. No live flags, team credentials, or private exploit offsets are documented.

Every entry explicitly separates:
- **HISTORICAL CONTEXT & PATTERN OBSERVATION**: The competition context. Generic CTFtime event links corroborate event existence, dates, and category distributions only; challenge concepts are documented as generalized competition archetypes unless accompanied by direct public writeups.
- **GENERALIZED REUSABLE LESSON**: The operational takeaway for autonomous solving systems.

---

### 1. Reverse Engineering → Cryptographic & Native Packing Pivot

#### Historical Context & Pattern Observation (Generalized Archetype)
A reusable archetype relevant to this competition lineage (reflecting multi-tier binary patterns observed across SVATTT and ASCIS preliminary and final rounds) features managed binaries distributed under the `rev` category that serve as thin loaders (e.g., .NET or Python wrappers) unrolling an obfuscated native dynamic library (`.so` or `.dll`). The native library further implements custom finite-field arithmetic (e.g., matrix exponentiation or custom elliptic curves) to verify input hashes.

This pattern is retained as a generalized archetype; the linked event pages establish event existence and category schedules, not the exact challenge implementations described here.

**Public Reference**:
- ASCIS 2021 Finals: https://ctftime.org/event/1460 (Event existence & category distribution)
- ASCIS 2023 Quals: https://ctftime.org/event/2085 (Event existence & category distribution)

#### Generalized Reusable Lesson
1. **Never commit solely to static decompiler tooling**: When a managed binary loads native extensions (`P/Invoke`, JNI, ctypes), halt managed decompilation and immediately inspect the native artifact.
2. **Detect Cryptographic Primitives**: If disassembly reveals constants such as `0x67452301` (MD5/SHA1), Rijndael S-boxes, or standard prime order constants, pivot the primary reasoning category from raw instruction-level tracing to cryptographic invariant reduction (`rev` + `crypto`).

---

### 2. Binary Deception & Decoy Flag Artifacts

#### Historical Context & Pattern Observation (Generalized Archetype)
A reusable archetype relevant to this competition lineage involves binary deception where unreferenced ASCII strings matching the competition flag regex format (e.g., `SVAT{fake_flag_for_strings_users}`) appear in the binary's `.rdata` or data sections. Running `strings | grep <FLAG_PREFIX>` immediately extracts this candidate decoy. However, the authentic runtime entry point dynamically decrypts or computes the flag, while the static plaintext string is never accessed by any cross-referenced basic block.

This pattern is retained as a generalized archetype; the linked event records establish event context and category presence, not the specific decoy implementation described here.

**Public Reference**:
- SVATTT 2021 Event Record: https://ctftime.org/event/1336 (Event existence)
- Cyber Security Community Vietnam Writeup Archive: https://whitehat.vn/ (Community archive)

#### Generalized Reusable Lesson
1. **Enforce Provenance Verification**: An extracted string matching the flag format is merely **candidate evidence**, not a confirmed solution.
2. **Cross-Reference Validation**: Before submitting any candidate found via static string search, verify that the string has active cross-references (`xrefs`) in the binary that lead to a verified success state.
3. **Execution Oracle**: Confirm candidate correctness against the local validation algorithm or official platform submission endpoint before closing the task.

---

### 3. Stateful Service & Proof-of-Work Gating in Binary Exploitation

#### Historical Context & Pattern Observation (Generalized Archetype)
A reusable archetype relevant to this competition lineage involves stateful gating and proof-of-work shielding prior to exposing memory corruption primitives:
1. Fast SHA256 / Hashcash Proof-of-Work (PoW) verification within a short timeout.
2. An interactive text-based state-machine (such as a banking or game simulation) where an internal state variable must reach an elevated threshold (`balance >= 1000000` or `rank == ADMIN`).
3. Only upon satisfying the state transition does the service expose the vulnerable memory buffer (e.g., heap use-after-free or format string vulnerability).

This pattern is retained as a generalized archetype; the linked event record establishes event existence and category schedules, not the specific game or PoW mechanics described here.

**Public Reference**:
- SVATTT 2021 Quals Archive: https://ctftime.org/event/1360 (Event existence & pwn category verification)

#### Generalized Reusable Lesson
1. **Decouple Game/State Logic from Memory Corruption**: Do not launch exploit generation immediately following `checksec`.
2. **Automate Protocol & State Replay**: Construct an interaction harness that reliably solves the initial PoW and steps through required game transitions before initiating heap grooming or ROP execution.

---

### 4. Remote vs. Local Runtime Divergence (Environment Asymmetry)

#### Historical Context & Pattern Observation (Generalized Archetype)
A reusable archetype relevant to this competition lineage involves remote-local environment divergence: challenge distributions provide a stripped binary without bundling `libc.so.6` or linker dependencies. Solvers constructing ROP chains against local host libraries (e.g., newer desktop glibc builds) encounter immediate remote failures due to differing function offsets, `movaps` 16-byte stack alignment preconditions, or altered allocator behaviors.

This pattern is retained as a generalized archetype; the linked event page documents event existence and category distribution, not the specific packaging described here.

**Public Reference**:
- ASCIS 2022 Finals Pwn Track: https://ctftime.org/event/1762 (Event existence)

#### Generalized Reusable Lesson
1. **Dynamic Libc Fingerprinting**: When libc is not provided, use an initial memory leak primitive to leak at least two function addresses from the Global Offset Table (GOT), such as `puts` and `__libc_start_main`.
2. **Libc Database Query**: Identify the exact remote libc build (using `libc-database` or `blukat.me`) and patch the local binary with `pwninit` / `patchelf` before finalizing ROP or heap exploits.

---

### 5. High-Volume Batch Binary Clustering

#### Historical Context & Pattern Observation (Generalized Archetype)
A reusable archetype relevant to this competition lineage involves high-volume batch binary sets: archives containing hundreds of small, procedurally generated checker binaries (e.g., dozens or hundreds of small ELF/PE files). Each binary executes an input permutation and algebraic check. Sequential interactive reverse engineering fails under contest time constraints, requiring programmatic batch clustering and constant extraction.

This pattern is retained as a generalized archetype; the linked event record confirms event existence and schedule, not the specific batch problem implementation.

**Public Reference**:
- ASCIS 2020 Writeup Collections: https://ctftime.org/event/1168 (Event existence)

#### Generalized Reusable Lesson
1. **Clustering via AST / Basic Block Fingerprinting**: Do not decompile sequentially. Sample 3–5 binaries, disassemble their main functions, and identify the invariant control-flow structure.
2. **Headless Extraction Pipeline**: Write a lightweight Python script using `capstone`, `pyelftools`, or `r2pipe` to programmatically extract the permutation tables and constant arrays across all binaries, generating the global solution in seconds.

---

### 6. Forensics Multi-Stage Pipeline: Document → Script → Shellcode → Payload

#### Historical Context & Pattern Observation (Generalized Archetype)
A reusable archetype relevant to this competition lineage involves multi-stage incident response and forensic triage: raw disk or memory artifacts capture a chained execution sequence (e.g., LNK shortcut -> obfuscated PowerShell script -> decompressed payload -> in-memory injection -> network C2 beacon). Triage requires systematic reconstruction of artifact transformations rather than searching for final indicators in the initial image.

This pattern is retained as a generalized archetype; the linked event record documents event existence and category schedules, not the specific intrusion artifact chain described here.

**Public Reference**:
- ASCIS 2023 Finals Incident Response Track: https://ctftime.org/event/1980 (Event existence)

#### Generalized Reusable Lesson
1. **Maintain Explicit Artifact Chains**: Do not treat the initial disk image as the final analysis object. Record each transformation: `Disk Image -> LNK -> Encoded PowerShell -> Decrypted Gzip -> Injected DLL -> C2 Config`.
2. **Isolate Decryption Engines**: Analyze obfuscated scripts using safe emulation or script decompilers rather than executing malware on native analysis hosts.

---

### 7. Cryptographic Protocol Invariant Auditing (Threshold / MPC / ZKP)

#### Historical Context & Pattern Observation (Candidate Archetype)
A reusable archetype relevant to this competition lineage (modeled by advanced candidate archetypes such as *Flag Keepers* and *FROST-MeetS*) provides multi-module codebases implementing threshold Schnorr signatures (FROST), zero-knowledge proofs, or homomorphic schemes. The operational vulnerability resides in protocol specification omissions rather than underlying elliptic curve math:
- Nonce aggregation omitting binding factors (enabling Wagner's ROS attack or signature forgery).
- Missing Fiat-Shamir transcript domain separation (permitting proof malleability).
- Incomplete bounds checking allowing negative values or modular wrap-around.

This pattern is retained as a generalized candidate archetype; the linked event listing establishes event timing and category presence, not the exact implementation details.

**Public Reference**:
- Regional Event Listing: https://ctftime.org/event/2390 (Event timing and track existence; challenge titles denote candidate archetypes modeling threshold Schnorr and GHASH collision)

#### Generalized Reusable Lesson
1. **Audit Protocol Invariants First**: Before attempting complex cryptanalysis on standard primitives (like Ed25519 or Secp256k1), trace the message flow:
   - Are nonces uniquely committed before shares are revealed?
   - Is the transcript hash strictly bound to all public inputs?
   - Are scalar values verified to reside within $[0, q-1]$?

---

### 8. PRNG State Recovery Leading to Asymmetric Key Collapse

#### Historical Context & Pattern Observation (Generalized Archetype)
A reusable archetype relevant to this competition lineage involves entropy provenance failures in asymmetric parameter generation: RSA primes or ECDSA nonces generated via standard pseudo-random number generators seeded with predictable or truncated entropy (e.g., timestamp seeds, linear congruential generators, or MT19937 state exposure). Reconstructing the PRNG state from minimal output reveals private parameters without requiring general integer factorization or discrete log attacks.

This pattern is retained as a generalized archetype; the linked event record establishes event existence, not the specific PRNG challenge implementation described here.

**Public Reference**:
- ASCIS 2022 Quals Cryptography Analysis: https://ctftime.org/event/1640 (Event existence)

#### Generalized Reusable Lesson
1. **Check Entropy Provenance Before Math Attacks**: Before spending hours attempting Coppersmith's theorem or ECM factorization on an RSA modulus, always check the source code generating the primes:
   - If primes are generated from a PRNG, recover the PRNG state rather than factoring $N$.
