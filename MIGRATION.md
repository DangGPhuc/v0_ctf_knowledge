# Migration Record: Core-Knowledge Decoupling

## Provenance

- **Source Repository**: `https://github.com/DangGPhuc/v0_ctf_solver`
- **Source Baseline Commit**: `183e5e6fa259c10eb472ec38b99964178357f8a3`
- **Migration Timestamp**: `2026-09-18T20:49:00Z`

## Checksums

- **`legacy/SAVED_NOTES.md` SHA-256**:
  `87d835d828a19ebbfd9eb400bc1977ffdc4c3d7594ad6c3d91ea884a7a87640c`
  (Verified exact bit-for-bit match against source repository)

## Corpus Audit Summary

| Category | Input Cards | Active Techniques (`cards/`) | Writeups Only (`writeups/`) | Discarded |
|---|---|---|---|---|
| `pwn` | 5 | 4 | 1 | 0 |
| `rev` | 4 | 4 | 0 | 0 |
| `crypto` | 6 | 5 | 1 | 0 |
| `web` | 8 | 6 | 2 | 0 |
| `forensics` | 1 | 1 | 0 | 0 |
| `hardware` | 1 | 1 | 0 | 0 |
| `blockchain` | 1 | 1 | 0 | 0 |
| `cloud` / `devsecops` | 3 | 3 | 0 | 0 |
| `boot2root` | 1 | 1 | 0 | 0 |
| `misc` | 10 | 6 | 4 | 0 |
| **Total** | **40** | **32** | **8** | **0** |

## External References Migrated

- **Deep-dive References**: 118 tactical markdown documents migrated from `.agents/skills/*/references/` and `reverse-skill/skills/references/` into `references/{pwn,rev,web,crypto,forensics,misc,general}/`.
- **Field Journal**: Migrated from `reverse-skill/skills/field-journal/` into `writeups/field-journal/`.
