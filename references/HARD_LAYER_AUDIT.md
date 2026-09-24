# Knowledge Repository Quality Audit: Active Cards Baseline

## Executive Summary

A comprehensive read-only quality assessment of the existing 56 active technique cards in `v0_ctf_knowledge` was conducted to establish a baseline prior to introducing the Hard-Challenge Reasoning Layer (Schema v2).

Overall repository health is strong:
- 100% compliance with Draft-07 JSON schema and taxonomy conventions.
- Zero plaintext flag leaks, credentials, or session cookies detected.
- Source references and cross-references resolve cleanly.

However, several legacy cards exhibit **weak retrieval signals** or **insufficient operational discrimination**, making them suboptimal for autonomous retrieval in complex competitions.

---

## 1. High-Value Existing Cards

These cards demonstrate exemplary technique abstraction, rich observable signals, and concrete verification steps:

| Card ID | Category | Strengths |
|---|---|---|
| `crypto.ecc.invalid-curve-small-subgroup` | `crypto` | Highly mathematical, explicit point validation checks, clear failure modes. |
| `crypto.zkp.groth16-trusted-setup-toxic-waste` | `crypto` | Clear abstraction of pairing equations, explicit parameter traps. |
| `pwn.heap.tcache-poisoning-arbitrary-write` | `pwn` | Detailed mitigation version boundaries (glibc 2.27 vs 2.32+ pointer mangling). |
| `pwn.rop.static-elf-syscall-chain` | `pwn` | Clean separation between gadget finding and execve register setup. |
| `web.jwt.multi-service-secret-leak` | `web` | Excellent multi-container architectural cross-correlation pattern. |
| `rev.arm-neon.simd-intrinsics` | `rev` | Actionable vector register table lookup inversion instructions. |

---

## 2. Weak-Signal & Challenge-Coupled Cards

These cards rely on sparse signals (often only 1–2 general strings) or lack robust discriminating criteria, causing retrieval false-positives:

| Card ID | Path | Weakness / Defect |
|---|---|---|
| `misc.encoding.chirality-bit-flipping` | `cards/misc/chirality-bit-flipping.yaml` | Overly terse signals ("Reference to chirality"); relies heavily on specific challenge framing rather than observable bitwise invariants. |
| `misc.audio.spectrogram-frequency-carving` | `cards/misc/audio-spectrogram-frequency-carving.yaml` | Sparse signals; does not distinguish DTMF, Morse code, or SSTV frequency modulations from raw visual spectrogram carving. |
| `rev.anti-debug.ptrace-self-tracing-unwind` | `cards/rev/ptrace-self-tracing-unwind.yaml` | Signals focus strictly on `ptrace(0,0,0,0)` without covering alternative anti-debug signals (e.g., `TracerPid` in `/proc/self/status` or RDTSC timing checks). |
| `web.auth.phpbb-loose-comparison-bypass` | `cards/web/phpbb-loose-comparison-bypass.yaml` | Tightly coupled to legacy PHP magic hashes (`0e...`); lacks generalized loose-type juggling patterns in modern PHP 8+ or other dynamic languages. |
| `forensics.packet.usb-pcap-keystroke-carving` | `cards/forensics/usb-pcap-keystroke-carving.yaml` | Signals identify generic USB interrupt transfers but omit USB HID mouse movement / descriptor variant discrimination. |

---

## 3. Future Normalization & Migration Candidates

In the upcoming solver-integration phase, the following cards should be migrated to `schema_version: 2` to benefit from secondary routing and statefulness models:

1. **`rev.anti-debug.ptrace-self-tracing-unwind`**:
   - Add `anti_automation_signals: ["anti-debug", "signal-handler-state-advance"]`
   - Add `secondary_categories: ["pwn"]`
2. **`web.jwt.multi-service-secret-leak`**:
   - Add `challenge_shapes: ["multi-service", "distributed"]`
   - Add `secondary_categories: ["crypto"]`
   - Add `statefulness: { level: "low" }`
3. **`pwn.vm.custom-bytecode-stack-underflow`**:
   - Add `challenge_shapes: ["custom-vm", "bytecode-interpreter"]`
   - Add `secondary_categories: ["rev"]`
4. **`misc.filesystem.littlefs-firmware-image-extract`**:
   - Add `artifact_flow`: `firmware-image -> littlefs -> extracted-binaries`
   - Add `secondary_categories: ["forensics", "rev"]`
