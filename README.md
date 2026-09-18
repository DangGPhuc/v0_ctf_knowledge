# v0_ctf_knowledge

Curated CTF technique cards, tactical references, and contest writeups for [`v0_ctf_solver`](https://github.com/DangGPhuc/v0_ctf_solver).

## Overview

`v0_ctf_knowledge` is an external, persistent knowledge repository decoupled from the lightweight solver core. The solver queries this repository on-demand in "Drive mode" via GitHub API / raw content caching without requiring a full repository clone.

## Structure

- `manifest.json`: Root metadata catalog and repository versioning.
- `index.jsonl`: Pre-built searchable index containing metadata, signals, tags, and blob SHAs for all active technique cards.
- `schemas/`: JSON schemas for declarative technique cards and writeup metadata.
- `cards/`: High-quality, technique-centric cards normalized into canonical categories:
  - `pwn/`, `rev/`, `web/`, `crypto/`, `forensics/`, `hardware/`, `blockchain/`, `cloud/`, `ai/`, `misc/`, `boot2root/`.
- `references/`: Tactical encyclopedias and deep-dive domain references.
- `writeups/`: Historical contest writeups (including legacy field journals).
- `legacy/`: Historical raw memory dumps, including `SAVED_NOTES.md`.
- `inbox/candidates/`: Incoming quarantine for newly solved challenge candidates awaiting quality validation.
- `scripts/`:
  - `validate.py`: Quality gate, schema verification, and secret/flag leakage scanner.
  - `dedupe.py`: Content and ID deduplication auditor.
  - `build_index.py`: Index and manifest generator.

## Security & Ethics Policy

1. **No Live Flags**: Real contest flags (`FLAG{...}`, `CTF{...}`) are never committed.
2. **No Credentials**: Session tokens, cookies, passwords, and private challenge URLs are strictly prohibited.
3. **Technique-Centric**: Knowledge cards distill the reusable mathematical or software primitive rather than challenge-specific gadget offsets.
