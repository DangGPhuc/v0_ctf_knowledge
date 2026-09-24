# Crypto Attack Router

This reference routes observable cryptographic challenge structures into cheap discriminating checks before expensive mathematical solving.

---

## Routing Matrix

| Observable Structure | Cheap Discriminating Checks | Likely Mathematical Route | Escalation / Hard Branch |
| :--- | :--- | :--- | :--- |
| **Alphabet shifts, substitution, repeated blocks, ASCII XOR** | Frequency analysis, index of coincidence, known flag prefix (`CTF{`), key-period GCD | Caesar/Vigenere, substitution solver, GF(2) linear system | Kasiski examination, multi-byte XOR linear algebra |
| **Block cipher with repeated 16-byte blocks** | Check ciphertext block equality across identical plaintext inputs | AES ECB mode chosen-plaintext block-by-block byte recovery | Padding oracle, CBC bit-flipping |
| **CTR / GCM mode with repeated nonce or keystream** | XOR two ciphertexts: $C_1 \oplus C_2 = P_1 \oplus P_2$ | Keystream reuse, crib dragging, GF($2^{128}$) GHASH tag forgery | Full GHASH polynomial system solve |
| **Hash / MAC / CRC with unpadded input or custom digest** | Merkle-Damgard construction test, length extension payload, GF(2) linearity | Length extension attack, CRC linear algebra in GF(2), meet-in-the-middle | Preimage search via SAT/SMT if state $\le 64$ bits |
| **RSA parameters ($n, e, c$)** | 1. $\gcd(n_i, n_j) > 1$<br>2. Exact root $c = m^e < n$<br>3. Common modulus $\gcd(e_1, e_2) = 1$<br>4. Small $d$: $e > n^{0.5}$ (Wiener/Boneh-Durfee)<br>5. Smooth $p-1$ (Pollard $p-1$)<br>6. Fermat: $|p-q| < n^{1/4}$ | Shared factor Euclidean reduction, integer root, Common Modulus, Continued fractions, ECM factorization | Coppersmith small roots, bivariate polynomial factorization, CADO-NFS |
| **ECC / Discrete Log ($P = kG$ or $g^x \equiv h$)** | 1. Singular curve: $4a^3 + 27b^2 \equiv 0 \pmod p$<br>2. Smooth group order $|E|$ or $p-1$<br>3. Anomalous curve: $|E(\mathbb{F}_p)| = p$<br>4. Reused signature $r$ or ephemeral state | Pohlig-Hellman, Smart's $p$-adic attack, additive/multiplicative curve map, linear scalar recovery | Pollard's Rho, Index Calculus, Weil/Tate pairings |
| **Biased or partial signature nonces (ECDSA / Schnorr)** | Nonce bit-length leakage (e.g. top $k$ bits zero or known per signature) | Hidden Number Problem (HNP) formulated as CVP / Kannan's embedding | LLL/BKZ lattice reduction with Babai nearest plane |
| **PRNG output stream (consecutive numbers or tokens)** | 1. Seed derived from timestamp (`time()`)<br>2. Full 32-bit state exposed (Mersenne Twister)<br>3. Linear Congruential Generator ($a, c, m$) | Untemper MT19937 state (624 values), solve LCG parameters via lattice/linear algebra | Truncated state via Z3 BitVec or CVP lattice |
| **Modular linear equations with small noise (LWE / Knapsack)** | Check if noise vector is genuinely bounded $\|e\|_\infty \ll q$; inspect matrix dimension | LLL reduction on centered basis, Babai CVP, orthogonal lattice | BKZ reduction (block size 20 to 50), CVP embedding |
| **Zero-Knowledge Proof / Arithmetic Circuit / R1CS** | Check for unconstrained signals, missing range checks, variable degree mismatch | Constraint satisfaction, polynomial interpolation, field linear algebra | Groth16 trusted setup toxic waste, pairing inversion |
| **Exotic Algebraic Structures (matrices, quaternions, semirings)** | Check commutativity, associativity, invertibility, group order, determinant invariants | Matrix Jordan normal form, eigenvalue decomposition, CRT reduction | SMT/CP-SAT integer programming |

---

## Detailed Branch Triage & Failure Modes

### 1. RSA & Factoring Triage

```text
Input: n, e, c
  ├─> gcd(n, known_pool) > 1? ───[YES]──> Factorization trivial via Euclidean algorithm.
  ├─> c < n and c^(1/e) exact? ──[YES]──> m = integer_root(c, e).
  ├─> Common n, different e? ────[YES]──> Extended Euclidean algorithm: a*e1 + b*e2 = 1 => c1^a * c2^b = m (mod n).
  ├─> e is large (d is small)? ──[YES]──> Wiener's attack (d < n^0.25) or Boneh-Durfee (d < n^0.292).
  ├─> is_square(n + k^2)? ───────[YES]──> Fermat factorization (|p - q| is small).
  ├─> Pollard p-1 succeeds? ─────[YES]──> p - 1 is B-smooth.
  └─> None of the above? ──────────────> Check Coppersmith (if partial p or m known), else escalate.
```

**Common Failure Modes**:
- Computing modular exponentiation in Python floats instead of `pow(c, d, n)`.
- Forgetting negative coefficients in Extended GCD: if $a < 0$, compute `pow(pow(c1, -1, n), -a, n)`.
- Modulus confusion: using public modulus $n$ as modulus for private exponent $d$ instead of $\phi(n)$.

---

### 2. Elliptic Curves & Signature Triage

```text
Input: Curve (p, a, b), Base G, Public key Q, Signatures (r_i, s_i, m_i)
  ├─> 4a^3 + 27b^2 == 0 (mod p)? ───[YES]──> Singular curve: map to additive or multiplicative group.
  ├─> Curve order is smooth? ────────[YES]──> Pohlig-Hellman discrete log.
  ├─> Curve order == p? ─────────────[YES]──> Smart's attack (p-adic logarithm).
  ├─> r_1 == r_2 for m_1 != m_2? ────[YES]──> Reused nonce: k = (h1 - h2)/(s1 - s2) mod n => d = (s1*k - h1)/r1 mod n.
  ├─> Partial nonce known (k bits)? ─[YES]──> Formulate as Hidden Number Problem (HNP) lattice.
  └─> None of the above? ───────────────────> Verify point representation (compressed vs uncompressed, affine vs projective).
```

**Common Failure Modes**:
- Point coordinates not on curve: always assert `(y^2 - (x^3 + a*x + b)) % p == 0`.
- Missing hash truncation: ECDSA hashes must be truncated to the bit-length of curve order $n$.
- Nonce subtraction sign errors: ensure modular inverse $(s_1 - s_2)^{-1} \pmod n$ is computed over the group order $n$, not base field $p$.

---

### 3. Lattice & Post-Quantum Triage

```text
Input: Matrix A, Vector b, Modulus q, Bound B
  ├─> Is the secret/error bounded? ─[NO]───> Ordinary linear algebra over GF(q).
  ├─> Can dimension be reduced? ────[YES]──> Eliminate unconstrained variables algebraically first.
  ├─> Center residues mod q? ───────[YES]──> Shift entries from [0, q) to [-q/2, q/2].
  ├─> Balance coordinate scales? ───[YES]──> Weight target coordinates so expected vector norm is minimal.
  ├─> Apply LLL first (fast, <30s) ─[FOUND]─> Verify candidate in original equations.
  └─> Vector norm too large? ───────────────> Increase sample count or escalate to BKZ (block size 20..40).
```

**Common Failure Modes**:
- Residues left uncentered in $[0, q)$: LLL cannot find short vectors if mean is $q/2$ instead of $0$.
- Transposed matrix: feeding column vectors to Sage `Matrix(ZZ, ...)` which expects rows.
- Premature BKZ: launching BKZ-50 on high dimensions when algebraic variable elimination was possible.
