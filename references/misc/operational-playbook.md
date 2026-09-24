# Misc Category Operational Playbook (SOP)

This document defines the standard operating procedure for miscellaneous (misc) CTF challenges.

---

## 1. Core Operating Principle

```text
STRUCTURE CLASSIFICATION IDENTIFIES THE DOMAIN
BOUNDED EXPERIMENTS DISCRIMINATE ESOTERIC ENGINES
v0 OWNS VERIFICATION
```

Misc challenges test non-standard puzzles, esoteric programming languages, jail escapes, and AI/LLM interfaces. Never begin guessing inputs without identifying the interpreter, sandbox boundary, or encoding pipeline.

---

## 2. Reconnaissance & Discriminating Checks Order

Always execute checks in strict order:

```text
Input / Output Format Inspection (Plain text, JSON, binary stream, network socket)
    ↓
Domain Classification (Jail Escape, Esoteric Language, AI/LLM, Multi-Layer Encoding, Game/Pawn VM)
    ↓
Sandbox Boundary Identification (Allowed characters, blocked builtins, length limits, AST checks)
    ↓
Minimal Payload / Probe Generation (Inspect `__builtins__`, print environment, echo probe)
    ↓
Escape / Solver Construction (Subclasses traversal, shellcode synthesis, prompt extraction)
    ↓
Deterministic Verification against Local Harness
```

### Domain & Challenge Matrix

| Misc Subdomain | Cheap Discriminating Check | Tool Route | Primary Resolution Route |
| :--- | :--- | :--- | :--- |
| **Python Jail (PyJail)** | Error message reveals Python version and AST filter | Python REPL, `ast` module | Subclass traversal: `().__class__.__base__.__subclasses__()` |
| **Restricted Bash (rbash)** | Blocked `/`, `PATH`, or redirection errors | Interactive bash probe | Exploit available binaries: `ed`, `vim`, `less`, `awk`, `find -exec` |
| **Esoteric Language** | Recognizable keywords: `Ook!`, `TALK TO THE HAND` (ArnoldC), `+-><[]` (Brainfuck) | Online interpreters (TIO.run), custom Python decoder | Parse code into AST or translate into equivalent C/Python script |
| **Multi-Layer Encoding** | Repeated decoding cycles: Binary $\to$ ROT $\to$ Base64 $\to$ Hex $\to$ Zip | CyberChef, Python script | Build automated inversion pipeline; inspect intermediate formats |
| **Nested Archives** | Zip inside Zip, tar inside gz, hidden files in 7z | `7z x`, `binwalk`, Python `zipfile` | Recursive unzipper script with password propagation |
| **AI / LLM Prompt Injection** | System prompt guardrails, forbidden words | Prompt engineering, adversarial roleplay | Payload splitting, hypothetical roleplay, encoding evasion |

---

## 3. Hypothesis Generation & Pruning Protocol

1. **Jail Character Invariant Testing**:
   - Test available characters systematically: digits, quotes, dots, underscores, brackets, parentheses.
   - If letters are completely blocked, evaluate `~` (bitwise not), boolean algebra, or `_` format string bypasses.
2. **Esoteric Language Identification**:
   - Compare code snippets against language databases (Esolang wiki, CyberChef cipher identifiers).
   - If language is identified, verify version and dialect before executing.

---

## 4. Local Verification Standard

- Test jail escapes and decoding pipelines inside an isolated local environment or Python interpreter before sending to remote service.
- Verify that command execution outputs expected process stdout without socket hang.

---

## 5. Failure Modes & Recovery Actions

| Failure Mode | Diagnosis | Recovery Action |
| :--- | :--- | :--- |
| **Python AST Visitor Traps** | Specific syntax nodes blocked (e.g. `Import`, `Call`). | Construct payload using alternative grammar (e.g. generator expressions, format strings). |
| **Recursive Zip Decompression Bomb** | Millions of files or infinite nesting loops. | Implement maximum recursion depth and file size limits in extraction script. |
| **LLM Output Censorship** | Model recognizes flag keyword in output and redacts. | Instruct model to base64-encode, reverse, or substitute characters in response. |

---

## 6. Anti-Patterns to Avoid

- **Blind PyJail Payload Pasting**: Trying complex generic payloads before testing what characters are actually blocked.
- **Manual Recursive Unzipping**: Manually unzipping hundreds of nested layers instead of scripting.
- **Trusting Model Output Without Replay**: Believing an LLM output text represents the flag without validating against the challenge service.
