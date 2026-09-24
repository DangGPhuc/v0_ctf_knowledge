# Instance Model & Lifecycle Reasoning

## Overview

Modern CTF competitions deploy target infrastructure across distinct lifecycle archetypes. A solver that assumes an immutable, static target will fail when operating against ephemeral containerized instances, per-team isolated instances, or dynamic attack-defense environments.

This reference documents the six canonical instance shapes, their restart semantics, evidence invalidation rules, and verification requirements prior to flag submission.

---

## 1. Canonical Instance Archetypes

### 1. STATIC
- **Definition**: Offline challenge attachment with no remote server component (pure Reversing, Forensics, Math Crypto, offline PCAP analysis).
- **Restart Dynamics**: None.
- **Evidence Staleness**: Static hashes, file offsets, and decrypted constants never expire.
- **Replayability**: 100% deterministic; any command can be replayed identically.
- **Pre-Submit Verification**: Verify candidate flag against static validation rules or flag hash.

### 2. REMOTE_FIXED
- **Definition**: Shared, persistent public server (e.g., `nc challenges.ctf.org 1337` or `http://web.ctf.org:8080`) shared by all contest participants.
- **Restart Dynamics**: Maintained by organizers; occasional periodic restarts or reboots upon service crash.
- **Evidence Staleness**: Database records or shared resources may be modified or wiped by other competing teams (race conditions or DoS).
- **Replayability**: Commands replaying state modifications may collide with concurrent team actions.
- **Pre-Submit Verification**: Ensure target flag belongs to official contest format and was retrieved from the target endpoint.

### 3. EPHEMERAL
- **Definition**: On-demand, dedicated container instances launched per team via platform button or API (e.g., CTFd containers, k8s pods with 15–30 minute TTLs).
- **Restart Dynamics**: The container terminates upon TTL expiry or manual restart. Port and host IP may change upon re-launch.
- **Evidence Staleness**:
  - Leaked heap/libc memory pointers are **invalidated**.
  - Generated session tokens and database rows are **wiped**.
  - Dynamic flags generated at container spin-up (`FLAG{<redacted>}`) are **re-generated**.
- **Replayability**: Exploit scripts must be fully automated from scratch, capable of running end-to-end against a fresh instance.
- **Pre-Submit Verification**: Assert that the candidate flag was generated and retrieved from the **CURRENT** active instance generation, not an expired one.

### 4. PER_TEAM
- **Definition**: Dedicated, persistent infrastructure provisioned specifically for a registered team (e.g., dedicated cloud VM or VPN-routed target subnet `10.x.team_id.y`).
- **Restart Dynamics**: Persistent throughout the tournament unless manually reset via dashboard.
- **Evidence Staleness**: State persists across connections. Persistent backdoors or modified files remain in place.
- **Replayability**: Replay may fail if a one-shot privilege escalation or payload has already consumed a non-renewable resource (e.g., dropping a root shell or overwriting a critical binary).
- **Pre-Submit Verification**: Verify that the exploit did not alter target flag files before reading.

### 5. DYNAMIC
- **Definition**: Services that actively alter internal keys, nonces, or challenge questions periodically or per-session (e.g., rotating cryptographic nonces, randomized mathematical challenges, dynamic PoW difficulty).
- **Restart Dynamics**: Internal state rotates continuously according to a server-side timer or state machine.
- **Evidence Staleness**: Single-use tokens, session IDs, and mathematical parameters expire rapidly (often within 10–60 seconds).
- **Replayability**: Static exploit replays will fail; solver must implement an adaptive client loop that reads live parameters and dynamically computes responses.
- **Pre-Submit Verification**: Check that response submission occurred within the active temporal window.

### 6. ATTACK_DEFENSE
- **Definition**: Live tick-based combat network where teams host vulnerable services (Vulnerable Services Engine) and patch their own while exploiting opposing teams.
- **Restart Dynamics**: Game engine advances in "ticks" (e.g., 2–5 minutes). Flags rotate every tick.
- **Evidence Staleness**: Old flags expire immediately at tick boundaries. Exploits must execute and submit within the current tick window.
- **Replayability**: Exploits must be packaged as headless exploit scripts executed automatically against all target IP addresses every tick.
- **Pre-Submit Verification**: Confirm flag ID matches the active game tick.

---

## 2. Evidence Invalidation & Re-verification Matrix

When an instance restarts or its generation changes:

```
┌─────────────────────────────────┬───────────────────────────────────────────┐
│ Stored Artifact / Evidence      │ Validity After Instance Restart           │
├─────────────────────────────────┼───────────────────────────────────────────┤
│ Extracted Binary / Source Code  │ VALID (Binary logic remains unchanged)    │
│ Protocol Specifications         │ VALID (Packet formats remain identical)   │
│ Leaked Memory Pointers (ASLR)   │ INVALID (Re-randomized on new process)    │
│ Heap Grooming Layout            │ INVALID (Must re-run allocation sequence) │
│ Session Cookie / JWT Bearer     │ INVALID (Signed with new runtime secret)  │
│ Database IDs / Object Keys      │ INVALID (Re-seeded database)              │
│ Candidate Flag                  │ INVALID IF DYNAMIC (Must re-exploit!)     │
└─────────────────────────────────┴───────────────────────────────────────────┘
```

---

## 3. Pre-Submission Safety Rule

**NEVER SUBMIT STALE EVIDENCE**:
Before submitting a candidate flag obtained from a remote service, verify:
$$\text{Generation}_{\text{candidate}} == \text{Generation}_{\text{active}}$$
If the container was restarted or timed out between candidate acquisition and submission, the candidate flag is invalid. The exploit must be re-run against the active container.
