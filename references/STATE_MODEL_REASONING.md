# State Model & Multi-Tier Stateful Reasoning

## Overview

Stateful CTF challenges require maintaining or advancing internal state before vulnerabilities can be triggered or flags released. Autonomous solvers often conflate distinct state boundaries, assuming that a network reconnect preserves session privileges, or conversely, that a TCP drop resets persistent backend storage.

This reference formalizes state dynamics, sources of state, and critical boundary partitions.

---

## 1. The Four Independent State Layers

Every stateful challenge interaction operates across four orthogonal state tiers. A solver must never assume that an event in one tier automatically syncs with another.

```
┌─────────────────────────────────────────────────────────────┐
│ 1. INSTANCE STATE (Container / Cloud Lifecycle)            │
│ Lifetime: From container spin-up until TTL expiry / reset    │
│ State: Ephemeral filesystem, DB records, dynamic secrets     │
├─────────────────────────────────────────────────────────────┤
│ 2. CHALLENGE STATE (Application Domain Model)               │
│ Lifetime: User session, game rank, balance, flag unlock gate│
│ State: Database rows, Redis cache, session tokens, nonces   │
├─────────────────────────────────────────────────────────────┤
│ 3. CONNECTION STATE (Transport Layer)                       │
│ Lifetime: Single TCP socket, TLS session, HTTP keep-alive   │
│ State: Memory heap layout, unbuffered stream, socket fd     │
├─────────────────────────────────────────────────────────────┤
│ 4. EXECUTOR STATE (Autonomous Solver Memory)                │
│ Lifetime: Agent runtime across iterations                   │
│ State: Leaked pointers, extracted tokens, confirmed facts   │
└─────────────────────────────────────────────────────────────┘
```

### Boundary Independence Matrix

| Action | Instance State | Challenge State | Connection State | Executor State |
|---|---|---|---|---|
| **TCP Socket Reconnect** | Preserved | May be preserved (if cookie/token used) or reset (if bound to process socket) | **RESET** (New process/heap) | Preserved |
| **HTTP Cookie Cleared** | Preserved | **RESET** to anonymous tier | Preserved (Keep-Alive) | Preserved |
| **Container Restart** | **RESET** (Filesystem, dynamic secrets wiped) | **RESET** | **RESET** | **STALE** (Stored leaks/tokens invalidated!) |
| **Subagent Fork** | Preserved | Preserved | Isolated / Closed | Copied / Inherited |

---

## 2. Common Sources of Challenge State

1. **Transport / Ephemeral Process**:
   - Process heap layout (ASLR base, tcache bins, chunk allocations).
   - Socket file descriptors, unread network buffers.
2. **Session & Cryptographic Tokens**:
   - Proof-of-Work (PoW) nonces (valid for single session or fixed time window).
   - Signed session cookies, JWT bearer tokens, anti-CSRF nonces.
3. **Application Domain / Logic**:
   - Game tier, player level, bank account balance.
   - Menu navigation depth (e.g., Sub-menu 3 -> Action 4).
   - Administrative privilege flags set in backend session stores.
4. **Backend Persistence**:
   - SQLite / PostgreSQL database rows.
   - Redis key-value pairs or temporary cache entries.

---

## 3. Stateful Triage & Pre-Exploitation Checklist

Before attempting memory corruption, business logic bypass, or flag retrieval, answer these four canonical state questions:

1. **What state am I currently in?**
   - E.g., `UNAUTHENTICATED`, `GUEST_TIER`, `ADMIN_LOBBY`, `VULNERABLE_PROMPT`.
2. **What capability is unlocked in this state?**
   - Does this state grant arbitrary file read? Does it expose an unchecked `malloc` size?
3. **What explicit transition advances state?**
   - What sequence of inputs (menu selections, token passing, computational PoW) triggers the state change?
4. **What does a reconnect or timeout do?**
   - Does reconnecting reset the game progress, or does a session identifier permit resuming?
   - If the process forks per connection, does heap grooming persist across connections? (No!).

---

## 4. Reconnection & Stale Evidence Traps

### The ASLR / Heap Re-randomization Trap
- Leaking a libc address on Connection 1 and sending an exploit payload on Connection 2 when the server executes `fork()` vs `execve()`:
  - If `fork()`: ASLR base remains identical across connections.
  - If `inetd` / `xinetd` / `socat` with `execve`: Each connection spawns a new binary instance with randomized ASLR and heap base! Reusing leaks across connections results in immediate `SIGSEGV`.

### The Container Expiry Trap
- On dynamic platform instances (e.g., CTFd instances with 15-minute lifetimes), long-running brute force or multi-step analysis may span an automatic container reset. When the container resets:
  - Dynamic flags, database records, and generated encryption keys are re-seeded.
  - The solver must monitor instance lifetime and re-verify connectivity prior to final payload dispatch.
