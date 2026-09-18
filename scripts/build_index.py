#!/usr/bin/env python3
"""
Index builder for v0_ctf_knowledge.
Generates or verifies:
1. index.jsonl: Searchable index entries for all active technique cards.
2. manifest.json: Metadata catalog of the knowledge repository.

With --check flag:
Asserts committed index.jsonl and manifest.json match generated output without modifying files.
Fails on drift.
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

def generate_index_and_manifest():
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
                "last_verified": data.get("last_verified", "2026-09-18"),
            }
            entries.append(entry)
        except Exception as e:
            print(f"[WARN] Error indexing {card_path}: {e}")

    manifest = {
        "repository": "DangGPhuc/v0_ctf_knowledge",
        "version": "2.0.0",
        "total_active_cards": len(entries),
        "categories": category_counts,
        "index_file": "index.jsonl",
        "schemas": {
            "technique_card": "schemas/technique-card.schema.json",
            "writeup_meta": "schemas/writeup-meta.schema.json"
        }
    }
    return entries, manifest

def main():
    check_mode = "--check" in sys.argv
    entries, manifest = generate_index_and_manifest()

    if check_mode:
        print("[*] Running index and manifest drift check (--check)...")
        if not INDEX_FILE.is_file():
            print("[FAIL] index.jsonl does not exist!")
            sys.exit(1)
        if not MANIFEST_FILE.is_file():
            print("[FAIL] manifest.json does not exist!")
            sys.exit(1)

        # Read existing index lines
        existing_index_lines = [l.strip() for l in INDEX_FILE.read_text(encoding="utf-8").splitlines() if l.strip()]
        generated_index_lines = [json.dumps(e, ensure_ascii=False) for e in entries]

        if len(existing_index_lines) != len(generated_index_lines):
            print(f"[FAIL] index.jsonl drift: committed has {len(existing_index_lines)} entries, generated has {len(generated_index_lines)} entries.")
            sys.exit(1)

        for i, (ext, gen) in enumerate(zip(existing_index_lines, generated_index_lines)):
            if ext != gen:
                print(f"[FAIL] index.jsonl drift at entry {i}:\n  Committed: {ext[:100]}...\n  Generated: {gen[:100]}...")
                sys.exit(1)

        # Read existing manifest
        existing_manifest = json.loads(MANIFEST_FILE.read_text(encoding="utf-8"))
        for k in ["repository", "version", "total_active_cards", "categories", "index_file", "schemas"]:
            if existing_manifest.get(k) != manifest.get(k):
                print(f"[FAIL] manifest.json drift in field '{k}':\n  Committed: {existing_manifest.get(k)}\n  Generated: {manifest.get(k)}")
                sys.exit(1)

        print(f"[OK] No drift detected. Committed index and manifest match generated output ({len(entries)} cards).")
        sys.exit(0)

    # Normal build mode: write files
    with open(INDEX_FILE, "w", encoding="utf-8") as f:
        for ent in entries:
            f.write(json.dumps(ent, ensure_ascii=False) + "\n")

    manifest["generated_at"] = datetime.now(timezone.utc).isoformat()
    with open(MANIFEST_FILE, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2, ensure_ascii=False)

    print(f"[OK] Successfully built index.jsonl ({len(entries)} cards) and manifest.json.")

if __name__ == "__main__":
    main()
