#!/usr/bin/env python3
"""
Full-Repository Validation Suite for v0_ctf_knowledge.
Enforces:
1. JSON Schema validation for all technique cards (schemas/technique-card.schema.json).
2. JSON Schema validation for writeup metadata (schemas/writeup-meta.schema.json).
3. Full-repository scanning for plaintext flags across cards, references, writeups, legacy, and inbox.
4. Full-repository scanning for leaked credentials (API tokens, session cookies, JWTs, private keys).
5. Dangling source_refs check (all source_refs must resolve to existing files).
6. Canonical taxonomy and canonical slug-like tags.
7. Unique active technique card IDs.
"""

import sys
import re
import json
import yaml
from pathlib import Path

try:
    import jsonschema
except ImportError:
    print("[FAIL] jsonschema package is required. Install via pip install jsonschema.")
    sys.exit(1)

ROOT = Path(__file__).resolve().parents[1]
CARDS_DIR = ROOT / "cards"
WRITEUPS_DIR = ROOT / "writeups"
SCHEMAS_DIR = ROOT / "schemas"

CARD_SCHEMA_FILE = SCHEMAS_DIR / "technique-card.schema.json"
WRITEUP_SCHEMA_FILE = SCHEMAS_DIR / "writeup-meta.schema.json"

CANONICAL_CATEGORIES = {
    "pwn", "rev", "web", "crypto", "forensics", "hardware",
    "blockchain", "cloud", "ai", "misc", "boot2root"
}

TAG_REGEX = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")

# Forbidden plaintext flag patterns (excluding intentional placeholders)
FLAG_PATTERN = re.compile(r"\b(FLAG|CTF|NNS|Null0rigin|HTB|picoCTF)\{([a-zA-Z0-9_\-!@#$%^&*+=?]+)\}", re.IGNORECASE)

CREDENTIAL_PATTERNS = [
    (re.compile(r"SESSION_COOKIE\s*=\s*['\"][0-9a-zA-Z_.-]{15,}['\"]"), "Leaked SESSION_COOKIE"),
    (re.compile(r"API_TOKEN\s*=\s*['\"][0-9a-zA-Z_.-]{15,}['\"]"), "Leaked API_TOKEN"),
    (re.compile(r"REFRESH_TOKEN\s*=\s*['\"][0-9a-zA-Z_.-]{15,}['\"]"), "Leaked REFRESH_TOKEN"),
    (re.compile(r"Bearer\s+ey[A-Za-z0-9-_=]{20,}\.[A-Za-z0-9-_=]{20,}"), "Leaked JWT Bearer token"),
    (re.compile(r"-----BEGIN [A-Z]+ PRIVATE KEY-----"), "Leaked private key"),
]

def is_placeholder_flag(val: str) -> bool:
    v = val.lower().strip()
    if "<redacted>" in v or "..." in v or v in ["xxx", "test", "fake", "example", "0"]:
        return True
    return False

def scan_full_repo_for_secrets() -> list[str]:
    errors = []
    scan_dirs = ["cards", "references", "writeups", "legacy", "inbox"]
    
    for sdir in scan_dirs:
        dpath = ROOT / sdir
        if not dpath.is_dir():
            continue
        for p in dpath.rglob("*"):
            if not p.is_file() or p.name.startswith("."):
                continue
            text = p.read_text(encoding="utf-8", errors="ignore")

            # Check flags
            for m in FLAG_PATTERN.finditer(text):
                flag_val = m.group(2)
                if not is_placeholder_flag(flag_val):
                    errors.append(f"Plaintext flag found in {p.relative_to(ROOT)}: {m.group(0)}")

            # Check credentials
            for pat, desc in CREDENTIAL_PATTERNS:
                if pat.search(text):
                    errors.append(f"{desc} in {p.relative_to(ROOT)}")

    return errors

def validate_all_cards(card_schema: dict) -> tuple[list[str], set[str]]:
    errors = []
    seen_ids = set()

    for ypath in sorted(CARDS_DIR.rglob("*.yaml")):
        rel = ypath.relative_to(ROOT)
        text = ypath.read_text(encoding="utf-8")
        try:
            data = yaml.safe_load(text)
        except Exception as e:
            errors.append(f"YAML parse error in {rel}: {e}")
            continue

        if not isinstance(data, dict):
            errors.append(f"Root element in {rel} must be dictionary")
            continue

        # 1. JSON Schema validation
        try:
            jsonschema.validate(instance=data, schema=card_schema)
        except jsonschema.ValidationError as ve:
            errors.append(f"Schema violation in {rel}: {ve.message}")

        # 2. Duplicate ID check
        cid = data.get("id", "")
        if cid in seen_ids:
            errors.append(f"Duplicate card ID '{cid}' in {rel}")
        seen_ids.add(cid)

        # 3. Canonical category check
        cat = data.get("category", "")
        if cat not in CANONICAL_CATEGORIES:
            errors.append(f"Non-canonical category '{cat}' in {rel}")

        # 4. Tags validation
        for tag in data.get("tags", []):
            if not TAG_REGEX.match(tag):
                errors.append(f"Invalid tag format '{tag}' in {rel} (must be lowercase alphanumeric hyphenated slug)")

        # 5. Dangling source_refs check
        for ref in data.get("source_refs", []):
            if ref.startswith("http://") or ref.startswith("https://"):
                continue
            ref_path = ROOT / ref
            if not ref_path.exists():
                errors.append(f"Dangling source_ref '{ref}' in {rel} (target does not exist)")

    return errors, seen_ids

def validate_all_writeups(writeup_schema: dict) -> list[str]:
    errors = []
    for ypath in sorted(WRITEUPS_DIR.glob("*.yaml")):
        rel = ypath.relative_to(ROOT)
        try:
            data = yaml.safe_load(ypath.read_text(encoding="utf-8"))
        except Exception as e:
            errors.append(f"YAML parse error in writeup {rel}: {e}")
            continue

        if not isinstance(data, dict):
            errors.append(f"Writeup {rel} must be a dictionary")
            continue

        try:
            jsonschema.validate(instance=data, schema=writeup_schema)
        except jsonschema.ValidationError as ve:
            errors.append(f"Writeup schema violation in {rel}: {ve.message}")

    return errors

def main():
    print("[*] Starting Full Knowledge Repository Validation...")
    total_errors = 0

    # 1. Load schemas
    try:
        card_schema = json.loads(CARD_SCHEMA_FILE.read_text(encoding="utf-8"))
        writeup_schema = json.loads(WRITEUP_SCHEMA_FILE.read_text(encoding="utf-8"))
    except Exception as e:
        print(f"[FAIL] Could not load JSON schema files: {e}")
        sys.exit(1)

    # 2. Secret and Flag scanning
    print("[*] Scanning full repository for plaintext flags and leaked credentials...")
    secret_errors = scan_full_repo_for_secrets()
    if secret_errors:
        print(f"[FAIL] Found {len(secret_errors)} secret/flag leakage issues:")
        for err in secret_errors:
            print(f"       - {err}")
        total_errors += len(secret_errors)
    else:
        print("[OK] Zero plaintext flags or credentials found across entire repository.")

    # 3. Validate cards
    print("[*] Validating technique cards against JSON schema and taxonomy...")
    card_errors, card_ids = validate_all_cards(card_schema)
    if card_errors:
        print(f"[FAIL] Found {len(card_errors)} technique card errors:")
        for err in card_errors:
            print(f"       - {err}")
        total_errors += len(card_errors)
    else:
        print(f"[OK] All {len(card_ids)} technique cards passed JSON schema, tags, and source_refs validation.")

    # 4. Validate writeups
    print("[*] Validating writeups against JSON schema...")
    writeup_errors = validate_all_writeups(writeup_schema)
    if writeup_errors:
        print(f"[FAIL] Found {len(writeup_errors)} writeup metadata errors:")
        for err in writeup_errors:
            print(f"       - {err}")
        total_errors += len(writeup_errors)
    else:
        print("[OK] All writeups passed JSON schema validation.")

    print(f"\n[*] Validation summary: {total_errors} total errors.")
    if total_errors > 0:
        sys.exit(1)

    print("[SUCCESS] All validation checks passed!")

if __name__ == "__main__":
    main()
