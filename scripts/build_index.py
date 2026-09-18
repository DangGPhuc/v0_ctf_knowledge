#!/usr/bin/env python3
"""
Index builder for v0_ctf_knowledge.
Generates:
1. index.jsonl: Searchable index entries for all active technique cards.
2. manifest.json: Metadata catalog of the knowledge repository.
"""

import sys
import json
import hashlib
import yaml
from pathlib import Path
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[1]
CARDS_DIR = ROOT / "cards"
INDEX_FILE = ROOT / "index.jsonl"
MANIFEST_FILE = ROOT / "manifest.json"

def build_index():
    entries = []
    category_counts = {}

    for card_path in sorted(CARDS_DIR.rglob("*.yaml")):
        try:
            content = card_path.read_text(encoding="utf-8")
            data = yaml.safe_load(content)
            if not isinstance(data, dict):
                continue
            
            blob_hash = hashlib.sha256(content.encode("utf-8")).hexdigest()
            rel_path = str(card_path.relative_to(ROOT))
            cat = data.get("category", "misc")
            category_counts[cat] = category_counts.get(cat, 0) + 1

            entry = {
                "id": data.get("id"),
                "title": data.get("title"),
                "kind": data.get("kind", "technique"),
                "category": cat,
                "tags": data.get("tags", []),
                "status": data.get("status", "active"),
                "summary": data.get("summary", ""),
                "signals": data.get("signals", []),
                "path": rel_path,
                "blob_sha": blob_hash,
                "tool_hints": data.get("tool_hints", []),
                "last_verified": data.get("last_verified", datetime.now(timezone.utc).strftime("%Y-%m-%d")),
            }
            entries.append(entry)
        except Exception as e:
            print(f"[WARN] Error indexing {card_path}: {e}")

    # Write index.jsonl
    with open(INDEX_FILE, "w", encoding="utf-8") as f:
        for ent in entries:
            f.write(json.dumps(ent, ensure_ascii=False) + "\n")

    # Write manifest.json
    manifest = {
        "repository": "DangGPhuc/v0_ctf_knowledge",
        "version": "2.0.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total_active_cards": len(entries),
        "categories": category_counts,
        "index_file": "index.jsonl",
        "schemas": {
            "technique_card": "schemas/technique-card.schema.json",
            "writeup_meta": "schemas/writeup-meta.schema.json"
        }
    }
    with open(MANIFEST_FILE, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2, ensure_ascii=False)

    print(f"[OK] Built index.jsonl ({len(entries)} cards) and manifest.json successfully.")
    return len(entries)

if __name__ == "__main__":
    count = build_index()
    if count == 0 and "--check" in sys.argv:
        print("[FAIL] No cards indexed!")
        sys.exit(1)
