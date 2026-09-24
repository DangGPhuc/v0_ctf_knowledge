# Formal Mathematical Handoff Specification

This specification defines the contract for decoupling messy CTF challenge artifacts from their underlying mathematical kernel. When a local solver reduces a problem to pure integer, polynomial, ring, or lattice constraints, it packages the problem into a formal mathematical handoff for specialized analysis or formal solver execution.

---

## 1. Architectural Boundary & Core Principle

```text
MESSY CTF CHALLENGE
        ↓
SOURCE / PROTOCOL AUDIT
        ↓
ALGEBRAIC / GEOMETRIC REDUCTION
        ↓
MATHEMATICAL KERNEL
        ↓
FORMAL HANDOFF SPECIFICATION
        ↓
SPECIALIST / SMT / LATTICE SOLVER
        ↓
CANDIDATE RESULT
        ↓
DETERMINISTIC REPLAY AGAINST ORIGINAL CHALLENGE
```

### The Invariant of Authority

```text
The mathematical specialist is NEVER authoritative.
Its output is a candidate derivation or solver proposal.
v0 local solver independently verifies the candidate
using original challenge evidence before accepting it.
```

---

## 2. Handoff Schema Structure

The formal mathematical handoff contains strictly mathematical abstractions:

```yaml
schema_version: 1

# 1. Mathematical Objective
objective: "Find an integer vector x satisfying A*x = b (mod q) with ||x||_inf <= B."

# 2. Mathematical Domain
domain: "integer lattice reduction / bounded CVP"

# 3. Target Variables & Domains
variables:
  - name: "x"
    domain: "Z^n"
    bounds: "|x_i| <= B"
  - name: "k"
    domain: "Z^m"
    bounds: "unbounded integer quotient"

# 4. Ring, Field, or Modulus Definition
modulus_or_field: "Z / qZ where q = 0x... (prime)"

# 5. Exact Algebraic Constraints
constraints:
  - "A * x - q * k = b"
  - "x_0 = 1 (normalization coordinate)"

# 6. Conventions & Normalization
normalization: "Affine coordinate with x_0 = 1"
coefficient_ordering: "Ascending degree: sum_{i=0}^d a_i * x^i"
endianness: "Little-endian byte interpretation for numerical vector mapping"

# 7. Serialized Numerical Artifacts
artifacts:
  - "matrix_A.json"
  - "vector_b.json"

# 8. Deterministic Verification Standard
verification:
  - "Substitute recovered x into A*x = b (mod q)."
  - "Assert max(|x_i|) <= B."
  - "Replay candidate against original challenge ciphertext or oracle output."

# 9. Requested Output
requested_output:
  - "solution.json"
  - "verify.sage"
```

---

## 3. Detailed Field Contracts

1. **`objective`**: Concise statement of the mathematical problem without challenge jargon, CTF titles, or narrative context.
2. **`domain`**: The mathematical discipline (`integer linear algebra`, `lattice reduction over Z`, `polynomial root finding over GF(p)`, `elliptic curve discrete logarithm`).
3. **`variables`**: Array of variable definitions with explicit mathematical domains and bounds.
4. **`modulus_or_field`**: The exact algebraic structure ($\mathbb{Z}/N\mathbb{Z}$, $\mathbb{F}_p$, $\mathbb{F}_{2^{128}}$, $\mathbb{Q}[x]/(x^n + 1)$).
5. **`constraints`**: Precise equations, congruences, or inequalities governing the solution.
6. **`normalization` & `coefficient_ordering`**: Explicit convention on polynomial ordering (ascending vs descending degree) and coordinate indexing to eliminate off-by-one and orientation bugs.
7. **`endianness`**: Byte-to-integer mapping convention (`big-endian` vs `little-endian`).
8. **`artifacts`**: Clean numerical JSON arrays or matrices containing only numbers.
9. **`verification`**: The exact algebraic condition that must be evaluated locally to prove correctness.

---

## 4. Legitimate Engineering Abstraction vs Filter Evasion

The formal mathematical handoff is designed to isolate complexity and enable clean verification.
- **DO NOT** use this format for filter evasion, lexical obfuscation, or disguising malicious intent.
- Keep only legitimate engineering abstractions: extract mathematical equations, isolate the numerical workspace, specify exact bounds, solve the formal model, and verify independently.

---

## 5. Verification & Replay Discipline

When the specialist returns a candidate:
1. Load candidate from `solution.json`.
2. Evaluate all equations specified under `verification`.
3. If verification passes algebraically, feed the recovered secret into the challenge decryptor.
4. If decryption matches challenge constraints, the hypothesis is confirmed.
5. If verification fails, diagnose discrepancies (e.g. sign conventions, basis transposition, modulus mismatch) rather than guessing.
