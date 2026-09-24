# Web Category Operational Playbook (SOP)

This document defines the standard operating procedure for web exploitation CTF challenges.

---

## 1. Core Operating Principle

```text
SOURCE-DRIVEN ARCHITECTURE AUDIT PRECEDES BLIND FUZZING
DATA-FLOW / SINK ANALYSIS PRECEDES PAYLOAD SPRAYING
v0 OWNS VERIFICATION
```

Never blindly run heavy directory fuzzers (`gobuster`, `dirsearch`, `ffuf`) against challenge infrastructure without auditing provided source code, routing tables, and API endpoints.

---

## 2. Reconnaissance & Discriminating Checks Order

Always execute checks in strict order:

```text
Provided Source Audit (Dockerfile, package.json, pom.xml, requirements.txt, composer.json)
    ↓
Framework & Technology Identification (Node/Express, Python/Flask/Django/FastAPI, PHP, Java/Spring, Ruby)
    ↓
Authentication & Authorization Architecture (JWT, sessions, OAuth, cookies, role checks)
    ↓
Routing & Endpoint Mapping (Express router, Flask `@app.route`, Spring controller annotations)
    ↓
Data-Flow & Source-to-Sink Analysis (User Input $\to$ SQL query, Template renderer, File system, Deserializer)
    ↓
Minimal Vulnerability Verification (Trigger benign error, out-of-band canary, or harmless probe)
    ↓
Exploitation & Flag Recovery (SQLi extraction, SSTI RCE, SSRF internal metadata, LFI session inclusion)
```

### Vulnerability Family & Discriminating Check Matrix

| Vulnerability Family | Cheap Discriminating Check | Exploitation Route | Escalation / Pivot |
| :--- | :--- | :--- | :--- |
| **SQL Injection (SQLi)** | `' OR 1=1 -- -` or `' UNION SELECT 1...` or syntax error | Union-based or error-based extraction | High-speed async binary search / time-based blind |
| **Server-Side Template Injection (SSTI)** | Input `{{7*7}}` or `${7*7}` or `<%= 7*7 %>` reflects `49` | Identify template engine (Jinja2, Twig, EJS, Thymeleaf) $\to$ RCE payload | Filter bypass (`request.args`, subclass traversal) |
| **JWT / Authentication** | Inspect JWT header: `alg: "none"`, missing signature verify, weak secret | Algorithm confusion (RS256 $\to$ HS256) or brute-force HMAC secret | Multi-service secret leakage via LFI/source audit |
| **Local File Inclusion (LFI)** | Param `page=...` loads local files; check path traversal `../` | Read source files or `/proc/self/environ` | `PHP_SESSION_UPLOAD_PROGRESS` LFI2RCE race condition |
| **Server-Side Request Forgery (SSRF)** | Service fetches user URL; test loopback `http://127.0.0.1` | Access internal microservices or cloud metadata (`169.254.169.254`) | Protocol smuggling (Gopher, Dict, DNS rebinding) |
| **Insecure Deserialization** | Base64 blobs starting with `rO0` (Java), `cos` (Python pickle), `O:` (PHP) | Generate gadget chain using tool (`ysoserial`, custom pickle opcodes) | Prototype pollution in Node.js (`__proto__`) |
| **Race Conditions** | Limit enforcement or state updates split across async handlers | Turbo Intruder / concurrent async requests | File upload / session destruction timing windows |

---

## 3. Hypothesis Generation & Pruning Protocol

1. **Source Available vs Black-Box**:
   - If source is provided, trace execution directly from router to database/system calls. **Do not guess parameters**.
   - If black-box, inspect HTTP headers, cookies, robots.txt, sitemap, HTML comments, and JavaScript bundles.
2. **Prune Incompatible Sinks**:
   - If SQL queries use parameterized prepared statements without string concatenation, prune SQLi hypotheses on those endpoints.
   - If template strings are static and variables are rendered safely (e.g., React JSX without `dangerouslySetInnerHTML`), prune XSS/SSTI.

---

## 4. Local Verification Standard

- Test payloads in local `docker compose` instance before firing against remote instance.
- Verify payload encoding (URL-encoding, JSON escaping, base64) to prevent unintended transport truncation.

---

## 5. Failure Modes & Recovery Actions

| Failure Mode | Diagnosis | Recovery Action |
| :--- | :--- | :--- |
| **WAF / Keyword Filter Block** | HTTP 403 or 400 when sending keywords (`SELECT`, `UNION`, `flag`, `sh`). | Use case variation, inline comments (`/**/`), URL double encoding, or concatenation (`concat()`). |
| **Race Window Missed** | Concurrent requests execute sequentially due to HTTP/1.1 connection re-use. | Use HTTP/2 single-packet attack or synchronize request batches with threading barriers. |
| **Blind SQLi Timeout / Jitter** | Remote server latency causes false positives in sleep-based blind SQLi. | Switch to differential content comparison (length/status) or increase sleep threshold with baseline comparison. |
| **Multi-Service Architecture Confusion** | Exploiting frontend proxy instead of internal target service. | Map internal service hostnames and ports from Dockerfile/nginx config; use SSRF or token forgery. |

---

## 6. Anti-Patterns to Avoid

- **Blind Directory Brute-Forcing**: Running mass wordlists that trip cloud rate limits or fail on non-standard routes.
- **Ignoring Source Code**: Spending hours guessing endpoints when `app.py` or `routes.js` is included in the challenge archive.
- **Overlooking Loose Type Comparisons**: In PHP (`==`), loose comparison `0 == "admin"` or `md5 == 0e...` can bypass authentication without SQLi.
