#!/usr/bin/env python3
"""
Validation script for v0_ctf_knowledge cards and references.
Enforces:
1. Valid YAML and schema conformance.
2. Canonical taxonomy (pwn, rev, web, crypto, forensics, hardware, blockchain, cloud, ai, misc, boot2root).
3. Secret & flag leakage scanning (FLAG{, CTF{, tokens, sessions).
4. Technique-centric rules (no empty signals, no generic placeholder primitives).
"""

import sys
import re
import yaml
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CARDS_DIR = ROOT / "cards"

FORBIDDEN_PATTERNS = [
    (re.compile(r"FLAG\{[^\n\r\}]{4,}\}", re.IGNORECASE), "Plaintext CTF flag found"),
    (re.compile(r"CTF\{[^\n\r\}]{4,}\}", re.IGNORECASE), "Plaintext CTF flag found"),
    (re.compile(r"Null0rigin\{[^\n\r\}]{4,}\}", re.IGNORECASE), "Plaintext contest flag found"),
    (re.compile(r"SESSION_COOKIE\s*=\s*['\"][0-9a-zA-Z_.-]{10,}['\"]"), "Leaked SESSION_COOKIE"),
    (re.compile(r"API_TOKEN\s*=\s*['\"][0-9a-zA-Z_.-]{10,}['\"]"), "Leaked API_TOKEN"),
    (re.compile(r"REFRESH_TOKEN\s*=\s*['\"][0-9a-zA-Z_.-]{10,}['\"]"), "Leaked REFRESH_TOKEN"),
    (re.compile(r"Bearer\s+ey[A-Za-z0-9-_=]+\.[A-Za-z0-9-_=]+"), "Leaked JWT Bearer token"),
]

CANONICAL_CATEGORIES = {
    "pwn", "rev", "web", "crypto", "forensics", "hardware",
    "blockchain", "cloud", "ai", "misc", "boot2root"
}

def validate_card(card_path: Path) -> list[str]:
    errors = []
    text = card_path.read_text(encoding="utf-8")

    # 1. Secret / Flag check
    for pat, desc in FORBIDDEN_PATTERNS:
        if pat.search(text):
            errors.append(f"{desc} in {card_path.name}")

    # 2. YAML parse check
    try:
        data = yaml.safe_load(text)
    except Exception as e:
        return [f"YAML parse error: {e}"]

    if not isinstance(data, dict):
        return ["Root element must be a dictionary"]

    # 3. Required fields
    required = ["schema_version", "id", "title", "kind", "category", "tags", "status", "summary", "signals", "technique"]
    for r in required:
        if r not in data:
            errors.append(f"Missing required field: '{r}'")

    cat = data.get("category", "")
    if cat not in CANONICAL_CATEGORIES:
        errors.append(f"Invalid non-canonical category: '{cat}'. Allowed: {sorted(list(CANONICAL_CATEGORIES))}")

    signals = data.get("signals", [])
    if not signals or not isinstance(signals, list):
        errors.append("Signals list cannot be empty or invalid")

    summary = data.get("summary", "")
    if not summary or len(str(summary).strip()) < 10:
        errors.append("Summary must be a descriptive string of at least 10 characters")

    # Check for placeholder generic strategy
    tech = data.get("technique", {})
    steps = tech.get("steps", []) if isinstance(tech, dict) else []
    if not steps:
        errors.append("Technique steps cannot be empty")
    elif len(steps) == 1 and steps[0].lower().strip() in ["static triage", "triage", "reverse engineering"]:
        errors.append(f"Low quality generic technique step: '{steps[0]}'")

    return errors

def main():
    total_cards = 0
    total_errors = 0

    print(f"[*] Validating cards in {CARDS_DIR}...")
    for yaml_path in CARDS_DIR.rglob("*.yaml"):
        total_cards += 1
        errs = validate_card(yaml_path)
        if errs:
            total_errors += len(errs)
            print(f"[FAIL] {yaml_path.relative_to(ROOT)}:")
            for e in errs:
                print(f"       - {e}")

    print(f"\n[*] Validation finished: {total_cards} cards inspected, {total_errors} errors found.")
    if total_errors > 0:
        sys.exit(1)
    print("[OK] All cards passed validation!")

if __name__ == "__main__":
    main()
