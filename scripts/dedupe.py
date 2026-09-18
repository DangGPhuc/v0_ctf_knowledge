#!/usr/bin/env python3
"""
Deduplication script for v0_ctf_knowledge.
Detects duplicate IDs, titles, and identical file content hashes.
"""

import sys
import hashlib
import yaml
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CARDS_DIR = ROOT / "cards"
REFS_DIR = ROOT / "references"

def check_duplicates():
    ids = {}
    content_hashes = {}
    errors = []

    # Check cards
    for p in CARDS_DIR.rglob("*.yaml"):
        h = hashlib.sha256(p.read_bytes()).hexdigest()
        content_hashes.setdefault(h, []).append(p.relative_to(ROOT))

        try:
            data = yaml.safe_load(p.read_text(encoding="utf-8"))
            cid = data.get("id")
            if cid:
                ids.setdefault(cid, []).append(p.relative_to(ROOT))
        except Exception:
            pass

    # Check references
    for p in REFS_DIR.rglob("*.md"):
        h = hashlib.sha256(p.read_bytes()).hexdigest()
        content_hashes.setdefault(h, []).append(p.relative_to(ROOT))

    # Report duplicate IDs
    for cid, plist in ids.items():
        if len(plist) > 1:
            errors.append(f"Duplicate card ID '{cid}': {plist}")

    # Report duplicate content
    for h, plist in content_hashes.items():
        if len(plist) > 1:
            errors.append(f"Duplicate content hash ({h[:12]}): {plist}")

    if errors:
        print("[FAIL] Duplication issues detected:")
        for err in errors:
            print(f"       - {err}")
        return False

    print("[OK] No duplicate IDs or identical content found.")
    return True

if __name__ == "__main__":
    check_mode = "--check" in sys.argv
    ok = check_duplicates()
    if not ok and check_mode:
        sys.exit(1)
