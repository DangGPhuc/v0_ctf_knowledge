# Historical Event Priors & Evidence Hierarchy

This reference documents observed historical tendencies from high-profile competitions (including CSCV and ASEAN Cyber Shield) and codifies the strict epistemological relationship between historical priors and current challenge evidence.

---

## 1. The Evidence Hierarchy Rule

```text
HISTORICAL KNOWLEDGE PROPOSES
CURRENT EVIDENCE DECIDES
v0 OWNS VERIFICATION
```

### Approved Reasoning Patterns

- "Historically observed in CSCV 2025: threshold signature schemes exhibited ephemeral nonce caching. If current evidence shows repeated signature commitments or shared session IDs, cheaply test equation subtraction."
- "Historically observed in ASEAN Cyber Shield: RSA challenges featured common moduli with multiple distinct public exponents. If challenge publishes multiple $(e_i, c_i)$ pairs with identical $n$, test $\gcd(e_1, e_2) = 1$ early."
- "Previous challenges included AES-GCM GHASH tag equalization. If the challenge exposes multiple keys and requires valid tags under both, evaluate GF($2^{128}$) polynomial linearity."

### Strictly Forbidden Reasoning Patterns

- ❌ "This year's challenge will use the same exploit as CSCV 2025."
- ❌ "This challenge is named similarly, so skip reconnaissance and immediately run the historical script."
- ❌ "Overriding observed challenge parameters because a past competition used different parameters."

---

## 2. Historical Observations Digest

### A. Sinh viên An ninh mạng (CSCV 2025)

| Category | Observed Pattern Family | Reusable Technical Observation | Cheap Discriminating Check |
| :--- | :--- | :--- | :--- |
| **Crypto** | AES-GCM GHASH Linearity | Dual-key verification with identical ciphertext. GHASH tag computation is linear over $\text{GF}(2^{128})$ with respect to ciphertext blocks. | Solve single 128-bit block equation in $\text{GF}(2^{128})$ to equalize authentication tags. |
| **Crypto** | FROST / Schnorr Nonce Reuse | Ephemeral session cache (e.g. 90-second TTL) reuses nonces $(d_i, e_i)$ across signatures for identical signers. | Two signatures with same nonces yield: $x = (z_1 - z_2)(c_1 - c_2)^{-1} \pmod n$. |
| **Rev** | ARM NEON / SIMD Vectors | Optimization using vector instructions (`veor`, `vadd`, `vqtbl1_s8` table lookups). | Emulate vector shuffle matrices directly or map byte permutations. |
| **Web** | Multi-Service Architecture | Microservice token sharing where an LFI or debug endpoint in one app leaks the JWT secret of another app. | Check Dockerfile and proxy routes for shared environmental secrets. |
| **Forensics** | DNS PCAP Exfiltration | Exfiltration split across DNS queries with base64/hex labels and sequence prefixes. | Extract subdomain queries, sort by sequence index, and reassemble payload. |
| **Forensics** | Windows Artifact Correlation | BitLocker recovery keys stored in desktop app caches (`AppData\Packages\`) and VMware DnD temp files. | Correlate `%TEMP%`, application packages, and `System.evtx` logs before brute-forcing. |

### B. ASEAN Cyber Shield (ACS)

| Category | Observed Pattern Family | Reusable Technical Observation | Cheap Discriminating Check |
| :--- | :--- | :--- | :--- |
| **Crypto** | RSA Common Modulus | Single modulus $n$ used with multiple coprime public exponents $e_1, e_2$. | Compute $\gcd(e_1, e_2) = 1$; recover plaintext via $c_1^a \cdot c_2^b \pmod n$. |
| **Crypto** | Large Linear Recurrences | High-order Fibonacci or recurrence constants ($k \ge 2^{24}$). | Use matrix exponentiation in $\mathcal{O}(d^3 \log k)$ instead of naive loops. |
| **Crypto** | Homomorphic RSA Bounds | Verification checks $m \ne \text{admin}$ but omits $m < n$ check. | Send $m' = m + n$; oracle signs $m'$ while $\text{pow}(m', d, n) = \text{pow}(m, d, n)$. |
| **Crypto** | Curve Parameter Recovery | Known points $(x_1, y_1), (x_2, y_2)$ on unknown Weierstrass curve $y^2 = x^3 + ax + b \pmod p$. | Solve 2 linear equations for $a$ and $b \pmod p$. |
| **Web** | PHP Session Upload LFI | `PHP_SESSION_UPLOAD_PROGRESS` enabled with local file inclusion. | Send multipart upload with custom progress key; race include `/tmp/sess_<id>`. |
| **Rev** | Instruction Permutation | Execution engine shuffles or remaps opcodes before execution. | Disassemble permutation mapping table; invert opcode dictionary. |

### C. General CyberShield 2025

| Category | Observed Pattern Family | Reusable Technical Observation | Cheap Discriminating Check |
| :--- | :--- | :--- | :--- |
| **Forensics** | File Signature Mismatch | Files given misleading extensions (e.g. JPEG file renamed to `.png`). | Inspect file magic bytes (`\xFF\xD8\xFF` vs `\x89PNG`). |
| **Rev** | LLVM IR Bitcode | Binary supplied as LLVM intermediate representation bitcode (`.bc`). | Disassemble with `llvm-dis` to human-readable `.ll` before decompiling. |
| **Forensics** | Nested Archive Containers | Passwords embedded in metadata or images for nested password-protected archives. | Check image EXIF and stegseek before wordlist brute force. |
