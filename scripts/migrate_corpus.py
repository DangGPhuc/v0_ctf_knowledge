#!/usr/bin/env python3
import os
import sys
import re
import json
import yaml
from pathlib import Path

SRC_DIR = Path("/home/kali/Documents/cyber_thread/ctf_suite/knowledge_base/cards")
DEST_ROOT = Path("/home/kali/Documents/v0_ctf_knowledge")
CARDS_DIR = DEST_ROOT / "cards"
WRITEUPS_DIR = DEST_ROOT / "writeups"
LEGACY_DIR = DEST_ROOT / "legacy"

CATEGORY_MAP = {
    "binary exploitation": ("pwn", ["binary-exploitation"]),
    "pwn": ("pwn", []),
    "reverse engineering": ("rev", ["reverse-engineering"]),
    "rev": ("rev", []),
    "cryptography": ("crypto", ["cryptography"]),
    "crypto": ("crypto", []),
    "web exploitation": ("web", ["web-exploitation"]),
    "web": ("web", []),
    "forensics": ("forensics", []),
    "hardware": ("hardware", ["hardware"]),
    "blockchain": ("blockchain", ["blockchain"]),
    "boot2root": ("boot2root", ["boot2root"]),
    "sanity": ("misc", ["sanity"]),
    "devsecoops": ("cloud", ["devsecops"]),
    "devsecops": ("cloud", ["devsecops"]),
    "misc": ("misc", []),
}

def normalize_category_and_tags(raw_cat: str):
    raw_cat = raw_cat.strip()
    tags = []
    if "(" in raw_cat:
        main_part, tag_part = raw_cat.split("(", 1)
        main_part = main_part.strip()
        tag_part = tag_part.rstrip(")").strip()
        tags.extend([t.strip().lower().replace(" ", "-") for t in re.split(r"[,/&]", tag_part) if t.strip()])
    else:
        main_part = raw_cat

    main_part_lower = main_part.lower()
    canonical_cat, base_tags = CATEGORY_MAP.get(main_part_lower, ("misc", [main_part_lower]))
    all_tags = list(dict.fromkeys(base_tags + tags))
    return canonical_cat, all_tags

audit_results = {
    "ACTIVE_TECHNIQUE": [],
    "WRITEUP_ONLY": [],
    "LEGACY": [],
    "DISCARD": [],
}

for yaml_path in sorted(SRC_DIR.rglob("*.yaml")):
    data = yaml.safe_load(yaml_path.read_text(encoding="utf-8"))
    raw_cat = data.get("category", "misc")
    title = data.get("title", yaml_path.stem)
    cid = data.get("id", yaml_path.stem)
    strat = data.get("strategy", [])
    signals = data.get("signals", [])
    fingerprint = data.get("fingerprint", {})
    
    canonical_cat, extra_tags = normalize_category_and_tags(raw_cat)
    card_tags = list(dict.fromkeys(fingerprint.get("tags", []) + extra_tags))
    if not card_tags:
        card_tags = [canonical_cat]

    # Clean signals
    clean_signals = [s for s in signals if s]
    if not clean_signals:
        file_types = fingerprint.get("file_types", [])
        if file_types:
            ft_str = ", ".join(str(f) for f in file_types)
            clean_signals.append(f"Target contains: {ft_str}")
        else:
            clean_signals.append(f"Artifact category match for {canonical_cat}")

    # Check quality
    steps = [str(s).strip() for s in strat if s]
    if len(steps) <= 1 and (not steps or steps[0].lower().strip() in ["static triage", "triage", "reverse engineering", ""]):
        # Discard / Low quality
        audit_results["DISCARD"].append({
            "id": cid, "title": title, "reason": "Generic placeholder strategy (Static triage only)"
        })
        continue

    # Check if purely a challenge writeup or generic technique
    is_writeup = False
    if len(steps) <= 2 or "read the rules" in title.lower() or "sanity" in card_tags:
        is_writeup = True

    if is_writeup:
        # Move to writeups
        writeup_entry = {
            "challenge_name": title,
            "category": canonical_cat,
            "tags": card_tags,
            "summary": data.get("summary", f"Challenge writeup for {title}"),
            "solution_steps": steps,
            "signals": clean_signals,
            "source_hash": data.get("source", {}).get("challenge_hash", "")
        }
        dest_writeup = WRITEUPS_DIR / f"{cid}.yaml"
        dest_writeup.parent.mkdir(parents=True, exist_ok=True)
        dest_writeup.write_text(yaml.dump(writeup_entry, sort_keys=False), encoding="utf-8")
        audit_results["WRITEUP_ONLY"].append({
            "id": cid, "title": title, "path": str(dest_writeup.relative_to(DEST_ROOT))
        })
    else:
        # Construct technique card
        clean_name = title.lower()
        for prefix in ["pwn_", "crypto_", "rev_", "web_", "misc_", "devsecoops_", "devsecops_", "sanity_", "boot2root_"]:
            if clean_name.startswith(prefix):
                clean_name = clean_name[len(prefix):]
        tech_slug = re.sub(r"[^a-z0-9]+", "-", clean_name).strip("-")
        tech_id = f"{canonical_cat}.{tech_slug}"

        technique_card = {
            "schema_version": 1,
            "id": tech_id,
            "title": f"Technique: {title}",
            "kind": "technique",
            "category": canonical_cat,
            "tags": card_tags,
            "status": "active",
            "summary": data.get("summary", f"Reusable technical pattern distilled from {title}"),
            "signals": clean_signals,
            "preconditions": data.get("preconditions", []),
            "technique": {
                "steps": steps
            },
            "verification": data.get("verification", ["Verify flag format match"]),
            "failure_modes": data.get("failure_modes", ["Mitigations or constraints prevent exploitation"]),
            "version_constraints": [],
            "tool_hints": [t for t in ["pwntools", "z3", "sage", "ida", "ghidra", "burp", "sqlmap", "ropper"] if any(t in s.lower() for s in steps)],
            "reusable_snippets": data.get("reusable_snippets", []),
            "source_refs": [f"writeups/{cid}.yaml"],
            "last_verified": "2026-09-18",
            "quality": {
                "confidence": "high",
                "reusable": True
            }
        }

        dest_card = CARDS_DIR / canonical_cat / f"{tech_slug}.yaml"
        dest_card.parent.mkdir(parents=True, exist_ok=True)
        dest_card.write_text(yaml.dump(technique_card, sort_keys=False), encoding="utf-8")
        audit_results["ACTIVE_TECHNIQUE"].append({
            "id": tech_id, "title": title, "path": str(dest_card.relative_to(DEST_ROOT))
        })

print("Audit Summary:")
print(f"  ACTIVE_TECHNIQUE : {len(audit_results['ACTIVE_TECHNIQUE'])}")
print(f"  WRITEUP_ONLY     : {len(audit_results['WRITEUP_ONLY'])}")
print(f"  DISCARD          : {len(audit_results['DISCARD'])}")
with open(DEST_ROOT / "MIGRATION_AUDIT.json", "w", encoding="utf-8") as f:
    json.dump(audit_results, f, indent=2)
