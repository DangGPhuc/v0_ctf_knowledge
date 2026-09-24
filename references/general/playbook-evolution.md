# Knowledge Playbook Evolution Design

This specification defines the knowledge-side contract for distilling solver trajectories (from `DiscoveryTree`, `ExperimentLedger`, and `EvidenceEvaluator`) into continuous category operational playbook evolution without capturing challenge-specific secrets.

---

## 1. Architectural Model

```text
SOLVER TRAJECTORY
(DiscoveryTree + ExperimentLedger + EvidenceEvaluator)
        ↓
SANITIZATION & SECRET SCRUBBING
(Remove flags, credentials, IPs, ports, one-off magic offsets)
        ↓
TELEMETRY DISTILLATION
(Extract: winning check, pruned hypotheses, effective tools, failure modes)
        ↓
PLAYBOOK DISTILLER
(Synthesizes process updates for category SOP)
        ↓
CANDIDATE PLAYBOOK PR
(Validated against schemas & deduplication gates)
        ↓
CANONICAL KNOWLEDGE PROMOTION
```

---

## 2. What Knowledge Must Learn vs Must NOT Learn

### What Knowledge MUST Learn (Heuristics & Process)

- **Discriminating Checks**: Which cheap check successfully separated plausible hypotheses early.
- **Misleading Hypotheses**: Which dead-end hypothesis consumed the most time/budget and why it was misleading.
- **Hypothesis Pruning Triggers**: What specific contradictory evidence justified abandoning a path.
- **Tool Effectiveness**: Which tool chains succeeded reliably (e.g. `llvm-dis` over raw binary disassembly).
- **Verification Proofs**: What deterministic check conclusively verified the solution before submission.
- **Failure Modes & Pitfalls**: Procedural mistakes encountered (e.g. uncentered lattice basis, missing 16-byte stack alignment).

### What Knowledge MUST NEVER Learn (Ephemera & Secrets)

- ❌ Real or candidate flag strings (e.g., `FLAG{...}`, `CTF{...}`).
- ❌ Passwords, hashes, private keys, or API tokens.
- ❌ Live challenge hostnames, IP addresses, or ports.
- ❌ Session cookies, JWTs, or Authorization headers.
- ❌ One-off challenge magic numbers, fixed stack offsets, or challenge-specific strings.

---

## 3. Playbook Evolution Prompt Contract

When distilling execution telemetry into an updated category playbook, the prompt contract enforces strictly procedural refinement:

```text
You are the Category Master Architect for CTF category: {category}.
Your objective is to update and refine the Operational Playbook based on the latest verified trajectory.

CRITICAL INSTRUCTIONS:
1. Focus STRICTLY on PROCESS, METHODOLOGY, and WORKFLOW.
2. DO NOT record challenge-specific trivia, specific passwords, specific primes, or flag strings.
3. Extract actionable heuristics:
   - Optimal reconnaissance order and discriminating checks.
   - Hypothesis triage: how to identify and prune dead ends early before wasting tokens/time.
   - Local verification standard before firing against remote.
   - Escalation trigger: when formal mathematical or symbolic abstraction should be used.
   - Anti-patterns: procedural traps, unnecessary brute-forcing, or missing checks observed.

Telemetry Input:
{sanitized_execution_summary}

Existing Playbook:
{existing_playbook_markdown}

Produce an updated, cohesive Markdown playbook preserving all operational sections.
```

---

## 4. Ingestion & Quality Gate

Every evolved candidate card or playbook must pass the standard repository validation suite:
1. `scripts/validate.py`: Zero schema errors, zero flag regex matches, zero credential matches, zero dangling refs.
2. `scripts/dedupe.py --check`: Zero duplicate IDs, zero identical file hashes.
3. `scripts/build_index.py`: Index and manifest cleanly rebuilt.
