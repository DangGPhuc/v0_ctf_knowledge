# CSCV Hard-Challenge Reasoning Layer Architecture

## Executive Overview

Naïve autonomous LLM solving loops often fail on difficult, hybrid, deceptive, stateful, and layered CTF challenges. In simplistic architectures, an agent reads the platform category label (e.g., `rev`), assumes a linear path (e.g., `decompile -> read -> write python solver`), gets trapped by anti-analysis or decoys, and hallucinates success without authoritative platform confirmation.

The CSCV Hard-Challenge Reasoning Layer upgrades autonomous agents from linear command runners into disciplined, scientific reasoning engines.

```
                    ┌─────────────────────────┐
                    │    CHALLENGE INTAKE     │
                    └────────────┬────────────┘
                                 │
                                 ▼
                    ┌─────────────────────────┐
                    │   MULTI-SIGNAL TRIAGE   │
                    └────────────┬────────────┘
                                 │
                                 ▼
                    ┌─────────────────────────┐
                    │   PRIMARY + SECONDARY   │
                    │   CATEGORY ROUTING      │
                    └────────────┬────────────┘
                                 │
                                 ▼
                    ┌─────────────────────────┐
                    │  SHAPE IDENTIFICATION   │
                    │  (Packed, Layered, etc.)│
                    └────────────┬────────────┘
                                 │
                                 ▼
                    ┌─────────────────────────┐
                    │ ARTIFACT / STATE MODEL  │
                    │   ENVIRONMENT MODEL     │
                    └────────────┬────────────┘
                                 │
                                 ▼
                    ┌─────────────────────────┐
                    │   KNOWLEDGE RETRIEVAL   │
                    └────────────┬────────────┘
                                 │
                                 ▼
                    ┌─────────────────────────┐
                    │ HYPOTHESIS FORMULATION  │
                    │ (H1, H2, discriminating)│
                    └────────────┬────────────┘
                                 │
                                 ▼
                    ┌─────────────────────────┐
                    │ DISCRIMINATING EXPERIMENT│
                    └────────────┬────────────┘
                                 │
                                 ▼
                    ┌─────────────────────────┐
                    │    EVIDENCE CAPTURE     │
                    └────────────┬────────────┘
                                 │
                                 ▼
                    ┌─────────────────────────┐
                    │  FACT / INFERENCE SPLIT │
                    │ (Confirmed vs Inferred) │
                    └────────────┬────────────┘
                                 │
                                 ▼
             ┌───────────────────┴───────────────────┐
             │                                       │
     [Info Gain == 0]                         [Info Gain > 0]
             │                                       │
             ▼                                       ▼
  ┌───────────────────────┐             ┌─────────────────────────┐
  │ PROGRESS WATCHDOG     │             │ PIVOT OR REFINE MODEL   │
  │ Stagnation counter++  │             └────────────┬────────────┘
  │ Trigger Strategy Pivot│                          │
  └───────────────────────┘                          ▼
                                        ┌─────────────────────────┐
                                        │   CANDIDATE SOLUTION    │
                                        └────────────┬────────────┘
                                                     │
                                                     ▼
                                        ┌─────────────────────────┐
                                        │INDEPENDENT VERIFICATION │
                                        │(Local + Remote Oracle)  │
                                        └────────────┬────────────┘
                                                     │
                                                     ▼
                                        ┌─────────────────────────┐
                                        │  AUTHORITATIVE SOLVED   │
                                        │  TRUTH (Platform Ack)   │
                                        └─────────────────────────┘
```

---

## 1. Why Hard Challenges Defeat Naive LLM Agents

Naive LLM agents operate under three fatal cognitive traps:
1. **Label Literalism**: Treating the challenge author's label as ground truth rather than an initial prior.
2. **Premature Convergence**: Jumping to exploit script generation upon finding the first plausible string or function name.
3. **Execution-Observation Decoupling**: Assuming that running a command successfully implies the conceptual hypothesis was validated.

Hard competitions (such as CSCV, ASCIS, HITCON, DEF CON Quals) deliberately weaponize these vulnerabilities against automated analysis.

---

## 2. Hybrid Category Failure

### Failure Mode
The platform marks a challenge as `rev`. The binary loads an embedded Python interpreter or native shared object that executes an AES-GCM verification routine, or communicates over a custom encrypted WebSocket protocol. The agent remains stuck using IDA Pro disassembly tools attempting to invert cryptographic S-boxes symbolically with Z3, ignoring the fact that the underlying primitive is an asymmetric discrete log or nonce-reuse flaw (`crypto`).

### Reasoning Protocol
- Platform category is a weak prior $P(\text{category})$.
- Triage must independently extract secondary domains:
  - Cryptographic constants (S-boxes, SHA initialization vectors, elliptic curve parameters $a, b, p, G$).
  - Network protocols (raw socket parsing, ASN.1/DER structures, protocol buffers).
  - Web wrappers (Electron runtimes, Node.js add-ons, WebSocket handlers).
- When a secondary domain requires domain-specific mathematical or protocol primitives, immediately pivot the subagent or retrieval query to the corresponding operational domain.

---

## 3. Layered Artifact Failure

### Failure Mode
The solver extracts an archive (e.g., zip or tar), discovers a script, and immediately treats the script as the target. In reality, the script unpacks a base64 payload, which drops a PE executable, which injects shellcode into memory. The agent stops at intermediate stages and analyzes loader stubs rather than the payload.

### Reasoning Protocol
- Maintain an explicit **Artifact Provenance Graph**.
- Every child artifact must record:
  - `parent`: Originating artifact ID.
  - `operation`: Unpack, decrypt, carve, compile, transpile.
  - `type`: Discovered MIME/format.
  - `interest`: Reason for escalation.
- Only terminal leaf payloads (the true decision logic or vulnerability sink) are valid targets for final exploit synthesis.

---

## 4. Stateful Service Failure

### Failure Mode
A pwn challenge requires completing a text-adventure game, answering a proof-of-work (PoW) challenge, and ranking up to an administrative tier before memory corruption primitives become accessible. The agent runs `checksec`, spots a buffer overflow, and sends an immediate ROP chain, failing because the service expects a series of state transitions before the vulnerable handler is reached.

### Reasoning Protocol
- Model the service as a formal **Finite State Machine (FSM)**:
  - $S$: Set of states (`UNAUTH`, `CHALLENGE_POW`, `GAME_LOBBY`, `ADMIN_MENU`, `EXPLOIT_WINDOW`).
  - $\Sigma$: Set of input symbols / verbs.
  - $\delta$: Transition functions $S \times \Sigma \to S'$.
  - Output triggers: Regex prompts signaling state progression.
- Understand reconnection reset risks: does socket disconnect wipe process memory, heap state, or database records?

---

## 5. Local / Remote Assumption Failure

### Failure Mode
The agent tests an exploit locally against Ubuntu 24.04 glibc 2.39 while the remote server runs Alpine Linux musl libc or an older Ubuntu 20.04 glibc 2.31 container. The exploit works locally and fails silently remotely. The agent hallucinates network issues instead of recognizing environment divergence.

### Reasoning Protocol
- Enforce strict fact partitioning:
  - `LOCAL_CONFIRMED`: Verified only inside local environment.
  - `REMOTE_CONFIRMED`: Verified via interaction with remote socket/HTTP endpoint.
  - `ASSUMED_SHARED`: Hypothesized identical properties awaiting proof.
- Never promote `ASSUMED_SHARED` to `REMOTE_CONFIRMED` without an observable remote probe (e.g., memory leak, banner fingerprint, timing oracle).

---

## 6. Decoy / Fake-Success Failure

### Failure Mode
The challenge binary contains an unreferenced string `FLAG{<redacted>}` in the `.rodata` section or a dead code branch that prints a fake victory message. The agent outputs the flag and terminates the run. The platform rejects the submission.

### Reasoning Protocol
- Provenance Discipline:
  - Is the string reachable from the entry point?
  - Does the verification function compare input against this string, or does it transform input into ciphertext?
  - Was the candidate generated dynamically at runtime or extracted statically?
- **Candidate Flag $\neq$ Solved Truth**: Only authoritative parsed platform confirmation (`CORRECT` or `ALREADY_SOLVED`) closes challenge state (HTTP 200 alone is not authoritative).
- **Candidate Rejection $\neq$ Hypothesis Refutation**: A rejected flag string does not refute the exploit mechanism that produced it.
- **No Intended-Path Requirement**: Unintended side-channel or alternative solutions accepted by the platform are fully valid solved truths.

---

## 7. Context-Loss Failure

### Failure Mode
In lengthy sessions, the LLM context window fills with repetitive disassembly dumps, hex strings, and failed test scripts. The model loses track of established truths and re-executes discarded hypotheses.

### Reasoning Protocol
- Compact, stateful artifacts must externalize memory:
  - `CONFIRMED FACTS`: Scoped claims supported by verified observations.
  - `REJECTED HYPOTHESES`: Hypotheses disproven by explicit falsification conditions; reopenable if their refuting basis collapses.
  - `CURRENT OBJECTIVE`: Singular focus for the next experiment.

---

## 8. Large-Codebase Failure

### Failure Mode
A cryptography or web challenge provides a repository with 50 source files (e.g., threshold signature scheme or full Django application). The agent starts linearly reading file after file, exhausting token limits without identifying the attack surface.

### Reasoning Protocol
- Architectural Surface Mapping:
  - Identify trust boundaries (Where does untrusted input enter?).
  - Locate verification equations and invariant checks (Where are signatures verified, HMACs checked, or access granted?).
  - Trace secrets and randomness (Where are keys generated, PRNG seeded, or nonces chosen?).
- Audit invariants rather than reading syntax.

---

## 9. Scale Failure

### Failure Mode
The challenge provides 1,000 ELF binaries (`checker_000.bin` to `checker_999.bin`) each checking one segment of the flag. The agent attempts to decompile each binary one by one using an interactive tool.

### Reasoning Protocol
- **Clustering and Family Synthesis**:
  - Sample 5 random binaries.
  - Extract section hashes, function graphs, and constant offsets.
  - Prove structural isomorphism: are all binaries compiled from the same template with parameterized constants?
  - Write an automated script utilizing headless parsing (e.g., `pefile`, `pyelftools`, or headless Angr/Binary Ninja) to batch extract parameters across all 1,000 files.

---

## 10. Stagnation / Loop Failure

### Failure Mode
The agent modifies an exploit script slightly (changing padding from 40 to 48, then 44, then 40 again) over 10 consecutive iterations with identical crashing results, without gaining any new information.

### Reasoning Protocol
- **Autonomous Progress Watchdog**:
  - Classify outcome: `KNOWLEDGE_DELTA`, `DATA_DELTA_ONLY`, `ZERO_INFORMATION`, `MEASUREMENT_ERROR`, `BLOCKED_PREREQUISITE`.
  - Apply **Table-Driven Operational Policy**:
    - Data delta alone (bytes generated, duplicate logs) does NOT constitute progress.
    - Tool timeout / execution failure (`MEASUREMENT_ERROR`) must never be treated as negative domain evidence.
    - If repetitive zero-information occurs with an alternative method available: trigger `CHANGE_METHOD`.
    - Budget exhaustion transitions a hypothesis to `DEPRIORITIZED`, never `REFUTED`.
    - Only explicit falsification conditions met by real contradictory evidence transition hypotheses to `REFUTED`.

---

## 11. Novelty Failure

### Failure Mode
The challenge features a novel primitive (e.g., custom virtual machine, hardware Verilog netlist, or hyperelliptic curve). The agent forces standard patterns (e.g., trying basic SQLi payloads or standard ROP gadgets) because it cannot pattern-match a known recipe.

### Reasoning Protocol
- Abstract First-Principles Reduction:
  - Decompose the system into: State, Instruction Set / Transitions, Input Mapping, Acceptance Predicate.
  - Formulate the problem as a constraint satisfaction problem (Z3, ILP, or SAT) or build a minimal emulator.

---

## 12. Evidence-First Recovery Protocol

When an attack fails:
1. **Do not guess**: Formulate a hypothesis $H$ with explicit expected evidence and falsification condition.
2. **Design a discriminating experiment**: What single observation would decisively discriminate between $H$ and $\neg H$?
3. **Capture immutable observation**: Store raw execution telemetry (`ObservationEvent`) without subjective claims.
4. **Targeted dependency re-evaluation**: Re-evaluate directly dependent claims and hypotheses without globally wiping state.
5. **Decide via operational policy**: Continue, change method, deprioritize, or escalate to strategic advisor.
