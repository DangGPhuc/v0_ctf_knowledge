# Crypto Category Operational Playbook (SOP)

This document defines the standard operating procedure for solving CTF cryptography challenges. It serves as an operational router across existing deep-dive references in `references/crypto/`.

---

## 1. Core Operating Principle

```text
HISTORICAL KNOWLEDGE PROPOSES
CURRENT EVIDENCE DECIDES
v0 OWNS VERIFICATION
```

Never brute-force, guess, or execute expensive solvers (BKZ, general factorization, CVP) until cheap discriminating tests have falsified simpler hypotheses.

---

## 2. Reconnaissance & Discriminating Checks Order

Always execute checks in strict order of computational cost:

```text
Artifact Inspection (file, head, size)
    ↓
Encoding Sanity (ASCII, hex, base64, ASN.1, PEM)
    ↓
Triage against Plaintext Invariants (flag prefix, known headers)
    ↓
Parameter Sanity (n, e, c bit-lengths, curve orders, matrix dimensions)
    ↓
Cheap Invariant Checks (GCDs, exact roots, small-factor bounds, linear relations)
    ↓
Algebraic / Structural Reductions
    ↓
Expensive Specialized Solvers (Coppersmith, LLL/BKZ, CVP, SMT)
```

### Cheap Discriminating Test Matrix

| Primitive Family | Cheap Discriminating Check | If Positive | If Negative |
| :--- | :--- | :--- | :--- |
| **RSA ($n, e, c$)** | `gcd(n1, n2) > 1` across moduli | Batch GCD / shared factor recovery | Test $e = 3$ exact root: $c = m^e < n$ |
| | $c < n$ and $m = \lfloor c^{1/e} \rfloor$, $m^e == c$ | Direct integer $e$-th root | Test Wiener/Boneh-Durfee ($e$ large, $d < n^{0.292}$) |
| | Common modulus $n$ with coprime exponents $e_1, e_2$ | Extended Euclidean / Common Modulus | Test Fermat ($|p - q| < n^{1/4}$) |
| | $p - 1$ or $q - 1$ smooth | Pollard's $p - 1$ algorithm | Check small prime factors with ECM |
| **ECC / Signatures** | Repeated signature nonce $r$ or ephemeral state | Linear subtraction recovers private scalar | Check small subgroup / invalid curve order |
| | Curve order $n$ is smooth | Pohlig-Hellman discrete logarithm | Check partial nonce bias ($k$ bits known $\to$ HNP/Lattice) |
| | Known points $(x_1, y_1), (x_2, y_2)$ on unknown curve | Solve linear system for $a, b \pmod p$ | Verify generator and domain parameters |
| **PRNG** | Generator recurrence state exposure (MT19937, LCG) | State untemper / recurrence inversion | Check truncated output $\to$ Z3 bit-vector / Lattice |
| | Time-based seeding (timestamp in seed) | Constrained search window around challenge time | Check bias across multiple outputs |
| **Symmetric / Block** | Identical 16-byte ciphertext blocks across queries | ECB mode confirmed $\to$ block-by-block chosen-plaintext | Check IV reuse in CTR/GCM or CBC bit-flipping |
| | GCM nonce reuse or known key streams | GHASH $\text{GF}(2^{128})$ linearity / tag forgery | Check padding oracle / error distinction |
| **Lattice / LWE** | Modular linear system with small error vector | LLL reduction on centered basis | Check exact linear algebra before lattice |

---

## 3. Hypothesis Generation & Pruning Protocol

1. **Formulate Explicit Hypothesis**: State primitive, presumed weakness, and the expected discriminating invariant.
2. **Set Experiment Budget**: Bound runtime (e.g., LLL $\le 30\text{s}$, GCD $\le 1\text{s}$, ECM $\le 60\text{s}$). Never run unbudgeted BKZ without dimension analysis.
3. **Falsification Gate**:
   - If an invariant test fails (e.g., $\gcd(e_1, e_2) \ne 1$ or $\Delta$ not smooth), **immediately prune** the hypothesis.
   - Do not escalate to larger parameters on a failing assumption. Return to primitive audit.
4. **Distinguish Encoding from Cryptography**: Verify whether data is multi-layer encoded (Base64, hex, ROT, XOR) before modeling it as asymmetric cryptography.

---

## 4. Operational Attack Routing

Refer to [attack-router.md](file:///home/kali/Documents/v0_ctf_knowledge/references/crypto/attack-router.md) for full mapping.

### A. Public Key (RSA / Diffie-Hellman)
- Check public exponent: $e = 3 \implies$ small root or Hastad broadcast.
- Check $d$: Wiener ($d < \frac{1}{3} n^{1/4}$) or Boneh-Durfee ($d < n^{0.292}$).
- Check modulus relations: shared primes across pool, $p \approx q$ (Fermat), $p-1$ smooth (Pollard $p-1$).
- Check protocol validation: unvalidated range $m + n$ in homomorphic or signing oracles.

### B. Elliptic Curves & Signatures
- Check curve singularity: $4a^3 + 27b^2 \equiv 0 \pmod p$.
- Check curve order: $E(\mathbb{F}_p)$ order smooth $\implies$ Pohlig-Hellman; anomalous curve ($|E| = p$) $\implies$ Smart's attack.
- Check nonce usage: identical $r$ or identical ephemeral state in Schnorr/ECDSA/FROST $\implies$ direct scalar recovery.
- Biased nonce: $\ge 3$ consecutive known bits $\implies$ Hidden Number Problem (HNP) via Babai/CVP.

### C. Post-Quantum & Lattices
- Identify the small quantity: error term, secret vector, or linear combination.
- Center modular residues: map $x \in [0, q)$ to $\left(-\frac{q}{2}, \frac{q}{2}\right]$.
- Reduce dimension: eliminate auxiliary variables algebraically before constructing the lattice basis.
- Apply LLL first; scale coordinate weights to balance norms; escalate to BKZ only if dimension $\le 60$.

---

## 5. Formal Mathematical Handoff

When local algebraic reduction isolates a clean Diophantine equation, polynomial system, or lattice kernel, decouple the mathematical problem from challenge context:
- Document the problem using the formal handoff schema in [formal-mathematical-handoff.md](file:///home/kali/Documents/v0_ctf_knowledge/references/crypto/formal-mathematical-handoff.md).
- Extract: Objective, Domain, Variables, Modulus/Ring, Constraints, Bounds, Artifacts, and Exact Verification Equation.
- The external mathematical solver/LLM provides a **candidate**, never an authoritative result.

---

## 6. Deterministic Local Verification Standard

A challenge is NOT solved until the candidate satisfies all original constraints:
1. **Re-encryption**: Encrypt candidate plaintext with challenge parameters; assert exact match with challenge ciphertext.
2. **Signature Verification**: Verify candidate signature against standard verification algorithm with challenge public key.
3. **Constraint Replay**: Substitute recovered secret scalars back into all original congruences and sample oracle responses.
4. **Flag Sanity**: A printable flag-shaped string that fails mathematical re-encryption is rejected as a hallucination or collision artifact.

---

## 7. Failure Modes & Recovery Actions

| Failure Mode | Diagnosis | Recovery Action |
| :--- | :--- | :--- |
| **Wrong Endianness** | Bytes converted to integer using `big` instead of `little` (or vice versa). | Check byte-order against standard specification or architecture endianness. |
| **Uncentered Residues** | Lattice CVP fails because entries are in $[0, q)$ instead of $[-q/2, q/2]$. | Center all modular differences: `((x + q//2) % q) - q//2`. |
| **Transposed Basis** | LLL matrix defined with vectors as columns instead of rows (or vice versa in Sage). | Verify whether library treats rows or columns as basis vectors (Sage `Matrix(ZZ, rows)` uses rows). |
| **Insufficient Samples** | HNP/LWE lattice fails to isolate unique short vector. | Compute theoretical sample lower bound $m \ge 2\sqrt{n \log q}$; collect more oracle queries. |
| **Oracle Jitter / False Rejection**| Remote connection dropped or network timeout caused partial query response. | Ensure local reproduction harness is deterministic before running against remote instance. |

---

## 8. Anti-Patterns to Avoid

- **No Complexity Budget**: Launching general integer factorization (`cado-nfs`, `factorint`) without checking bit-length or ECM.
- **Lattice Before Algebra**: Constructing a high-dimension lattice before eliminating variables algebraically.
- **Trusting Model Output Without Replay**: Accepting an LLM derivation without re-running the verification script.
- **Ignoring Bounds**: Setting arbitrary bounds in CVP/SMT without verifying mathematical bounds from the algorithm.
- **Repeated Hypothesis Trapping**: Retrying variations of a rejected hypothesis after invariant violation.
