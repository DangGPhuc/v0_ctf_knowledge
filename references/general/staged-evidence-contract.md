# Staged Evidence Contract

This document formalizes the five-stage evidence ladder and core epistemological invariants required across all CTF categories.

---

## 1. The Five-Stage Evidence Ladder

Every hypothesis and technical exploit path must progress through five formal verification gates:

```text
1. CLASSIFICATION
   Artifact & primitive family supported by direct, reproducible observations.
       ↓
2. WEAKNESS
   Minimal source-level condition, mathematical calculation, or measured behavior
   demonstrating non-standard behavior or flaw.
       ↓
3. MODEL
   Formal algebraic or procedural model specifying variables, domains,
   equations, bounds, conventions, and memory layouts.
       ↓
4. SOLVE
   Deterministic, reproducible script and versioned input artifacts.
       ↓
5. VERIFY
   Candidate solution independently satisfies all original challenge constraints
   and reproduces observed behavior.
```

---

## 2. Core Epistemological Invariants

The following non-negotiable invariants prevent false completion declarations:

```text
Plausible Hypothesis           ≠   Confirmed Weakness
Short Lattice Vector           ≠   Secret Vector
Printable ASCII String         ≠   Verified Plaintext
LLM / Specialist Derivation    ≠   Solved Challenge
Candidate Flag-Shaped String   ≠   Canonical Solved Truth
```

### Explanation of Invariants

1. **Plausible Hypothesis $\ne$ Confirmed Weakness**:
   - A hypothesis that sounds clever or matches a known CTF trick remains unproven until a minimal experiment reproduces the flaw (e.g. a modular root test or a crash under debugger).
2. **Short Lattice Vector $\ne$ Secret Vector**:
   - Lattice reduction algorithms (LLL/BKZ) will always produce short vectors in any lattice. A vector is only the secret if its coordinates satisfy the original problem congruences and bounds.
3. **Printable ASCII String $\ne$ Verified Plaintext**:
   - Partial decryption with a wrong key or incorrect mode often yields printable fragments. Plaintext is only verified if it reproduces the challenge ciphertext upon re-encryption or possesses verified semantic integrity.
4. **LLM / Specialist Derivation $\ne$ Solved Challenge**:
   - An external model or specialist may hallucinate intermediate steps or sign conventions. The solver must independently execute the code and verify the output.
5. **Candidate Flag-Shaped String $\ne$ Canonical Solved Truth**:
   - CTF challenges frequently deploy decoy flags (e.g. `<redacted_placeholder_flag>`, honeypots). A candidate flag is only canonical if it was recovered through the verified exploit path against the challenge oracle.

---

## 3. Evidence Matrix by Stage

| Stage | Minimum Required Evidence | Disqualifying Evidence |
| :--- | :--- | :--- |
| **Classification** | File type, architecture, cryptographic primitive, framework version confirmed. | Contradictory magic bytes or unsupported opcode architecture. |
| **Weakness** | Smallest test script demonstrating abnormal behavior or invariant violation. | Test script produces expected standard pseudorandom/secure output. |
| **Model** | Complete mathematical system or memory layout with explicit bounds. | Unspecified dimensions, missing modulus, or ambiguous endianness. |
| **Solve** | Reproducible Python/Sage script with deterministic execution. | Unbounded runtime without complexity estimate. |
| **Verify** | Full replay against challenge service or original ciphertext. | Re-encryption mismatch or failed assertion in verification routine. |
