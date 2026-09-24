#!/usr/bin/env python3
"""
Regression tests for Schema v2 & Hard-Challenge Reasoning Layer metadata.
Tests:
1. schema_version 1 still works
2. schema_version 2 hybrid card works
3. unsupported secondary category fails
4. primary duplicated in secondary fails
5. duplicate secondary category fails
6. invalid statefulness fails
7. invalid instance type fails
8. schema v1 backward compatibility via validator
9. writeup provenance fields accepted
10. verified writeup without source fails
11. dangling source_ref detection
12. index includes hybrid metadata on real card
"""

import json
import unittest
from pathlib import Path
import jsonschema

ROOT = Path(__file__).resolve().parents[1]
SCHEMAS_DIR = ROOT / "schemas"
CARD_SCHEMA_FILE = SCHEMAS_DIR / "technique-card.schema.json"
WRITEUP_SCHEMA_FILE = SCHEMAS_DIR / "writeup-meta.schema.json"

# Import validator helpers directly
import sys
sys.path.insert(0, str(ROOT / "scripts"))
import validate
from build_index import generate_index_and_manifest

class TestSchemaV2Regression(unittest.TestCase):
    def setUp(self):
        self.schema = json.loads(CARD_SCHEMA_FILE.read_text(encoding="utf-8"))
        self.writeup_schema = json.loads(WRITEUP_SCHEMA_FILE.read_text(encoding="utf-8"))

    def test_schema_v1_valid(self):
        """Ensure standard schema_version: 1 card validates successfully without v2 fields."""
        card = {
            "schema_version": 1,
            "id": "pwn.test-dummy-v1",
            "title": "Technique: Standard Dummy v1",
            "kind": "technique",
            "category": "pwn",
            "tags": ["pwn", "test-tag"],
            "status": "active",
            "summary": "A valid schema version 1 technique card.",
            "signals": ["Dummy signal one", "Dummy signal two"],
            "technique": {
                "steps": ["Step 1: run probe", "Step 2: trigger condition"]
            },
            "verification": ["Condition triggered locally"],
            "failure_modes": ["Timeout occurred"]
        }
        jsonschema.validate(instance=card, schema=self.schema)
        errors = validate.validate_card_data(card, self.schema)
        self.assertEqual(errors, [], f"Expected 0 errors for v1 card, got: {errors}")

    def test_schema_v2_hybrid_card_valid(self):
        """Ensure full schema_version: 2 hybrid card validates with all reasoning fields."""
        card = {
            "schema_version": 2,
            "id": "misc.test-hybrid-v2",
            "title": "Technique: Full Hybrid Test v2",
            "kind": "technique",
            "category": "misc",
            "secondary_categories": ["rev", "crypto"],
            "challenge_shapes": ["packed", "layered", "native-extension"],
            "anti_automation_signals": ["fake-flag", "anti-debug"],
            "statefulness": {
                "level": "medium",
                "state_sources": ["TCP socket", "menu selection"],
                "reset_risks": ["Disconnect drops state"]
            },
            "remote_local_asymmetry": {
                "possible": True,
                "signals": ["Missing database locally"],
                "consequences": ["Local exploit cannot guess secret"]
            },
            "artifact_flow": [
                {
                    "from": "firmware-dump",
                    "operation": "extract-squashfs",
                    "to": "native-binary",
                    "evidence": "binwalk header match"
                }
            ],
            "instance_model": {
                "type": "ephemeral",
                "generation_sensitive": True,
                "restart_invalidates": ["auth tokens", "heap layout"],
                "remote_only_resources": ["server secret key"]
            },
            "reasoning": {
                "initial_questions": ["What is the primary constraint?"],
                "confirming_evidence": ["Decompiler shows AES S-box in native library"],
                "contradicting_evidence": ["Plaintext flag string found in unreferenced section"],
                "pivot_triggers": ["Zero information gain after 3 attempts"],
                "stop_conditions": ["Authoritative flag accepted by server"],
                "progress_signals": ["State advanced to level 2"],
                "failure_recovery": ["Re-read network traffic dump"]
            },
            "tags": ["hybrid", "reasoning", "v2-test"],
            "status": "active",
            "summary": "A comprehensive schema v2 hybrid test card.",
            "signals": ["Signal indicating hybrid category", "Second signal"],
            "technique": {
                "steps": ["Step 1: triage", "Step 2: solve"]
            }
        }
        # JSON Schema check
        jsonschema.validate(instance=card, schema=self.schema)
        # Full validator helper check
        errors = validate.validate_card_data(card, self.schema)
        self.assertEqual(errors, [], f"Expected 0 errors for v2 card, got: {errors}")
        # Category duplication check
        self.assertNotIn(card["category"], card["secondary_categories"])
        for sc in card["secondary_categories"]:
            self.assertIn(sc, validate.CANONICAL_CATEGORIES)
        self.assertIn(card["statefulness"]["level"], validate.VALID_STATEFULNESS_LEVELS)
        self.assertIn(card["instance_model"]["type"], validate.VALID_INSTANCE_TYPES)

    def test_unsupported_secondary_category(self):
        """Ensure non-canonical secondary category causes validation failure."""
        card = {
            "schema_version": 2,
            "id": "misc.invalid-sec-cat",
            "title": "Invalid Secondary Category",
            "kind": "technique",
            "category": "misc",
            "secondary_categories": ["nonexistent_category"],
            "tags": ["test"],
            "status": "active",
            "summary": "Invalid secondary category test card.",
            "signals": ["Some signal"],
            "technique": {"steps": ["Step 1"]}
        }
        with self.assertRaises(jsonschema.ValidationError):
            jsonschema.validate(instance=card, schema=self.schema)
        errors = validate.validate_card_data(card, self.schema)
        self.assertTrue(
            any("Non-canonical secondary category 'nonexistent_category'" in e for e in errors),
            f"Expected non-canonical category error, got: {errors}"
        )

    def test_primary_duplicated_in_secondary_fails(self):
        """Ensure primary category duplicated in secondary_categories is flagged by validator rules."""
        card = {
            "schema_version": 2,
            "id": "rev.duplicate-cat",
            "title": "Primary Duplicated in Secondary",
            "kind": "technique",
            "category": "rev",
            "secondary_categories": ["crypto", "rev"],
            "tags": ["test"],
            "status": "active",
            "summary": "Duplicate primary in secondary category test card.",
            "signals": ["Some signal"],
            "technique": {"steps": ["Step 1"]}
        }
        errors = validate.validate_card_data(card, self.schema)
        self.assertTrue(
            any("Primary category 'rev' is duplicated in secondary_categories" in e for e in errors),
            f"Expected duplicate category error, got: {errors}"
        )

    def test_duplicate_secondary_category(self):
        """Ensure duplicate secondary categories are flagged by validator."""
        card = {
            "schema_version": 2,
            "id": "misc.duplicate-sec-cat",
            "title": "Duplicate Secondary Category Test",
            "kind": "technique",
            "category": "misc",
            "secondary_categories": ["crypto", "crypto"],
            "tags": ["test"],
            "status": "active",
            "summary": "Duplicate secondary category test card.",
            "signals": ["Some signal"],
            "technique": {"steps": ["Step 1"]}
        }
        errors = validate.validate_card_data(card, self.schema)
        self.assertTrue(
            any("Duplicate secondary category 'crypto'" in e for e in errors),
            f"Expected duplicate secondary category error, got: {errors}"
        )

    def test_v1_backward_compatibility(self):
        """Ensure schema v1 cards pass full validator with zero errors."""
        card = {
            "schema_version": 1,
            "id": "web.v1-compat-card",
            "title": "Technique: Standard Schema V1 Compatibility",
            "kind": "technique",
            "category": "web",
            "tags": ["web", "compatibility-test"],
            "status": "active",
            "summary": "A legacy schema v1 card without any v2 reasoning extensions.",
            "signals": ["Standard HTTP header reflection", "Error trace detected"],
            "technique": {
                "steps": ["Step 1: Send request", "Step 2: Inspect response"]
            },
            "verification": ["Header reflected in response"],
            "failure_modes": ["WAF block on payload"]
        }
        errors = validate.validate_card_data(card, self.schema)
        self.assertEqual(errors, [], f"Expected 0 errors for v1 card, got: {errors}")

    def test_invalid_statefulness_fails(self):
        """Ensure invalid statefulness level fails schema validation."""
        card = {
            "schema_version": 2,
            "id": "misc.invalid-state",
            "title": "Invalid Statefulness Test",
            "kind": "technique",
            "category": "misc",
            "statefulness": {
                "level": "extreme"  # Invalid! Must be none|low|medium|high
            },
            "tags": ["test"],
            "status": "active",
            "summary": "Invalid statefulness level test card.",
            "signals": ["Some signal"],
            "technique": {"steps": ["Step 1"]}
        }
        with self.assertRaises(jsonschema.ValidationError):
            jsonschema.validate(instance=card, schema=self.schema)

    def test_invalid_instance_type_fails(self):
        """Ensure invalid instance_model type fails schema validation."""
        card = {
            "schema_version": 2,
            "id": "misc.invalid-instance",
            "title": "Invalid Instance Type Test",
            "kind": "technique",
            "category": "misc",
            "instance_model": {
                "type": "bare-metal-dedicated"  # Invalid!
            },
            "tags": ["test"],
            "status": "active",
            "summary": "Invalid instance type test card.",
            "signals": ["Some signal"],
            "technique": {"steps": ["Step 1"]}
        }
        with self.assertRaises(jsonschema.ValidationError):
            jsonschema.validate(instance=card, schema=self.schema)

    def test_writeup_provenance_schema_acceptance(self):
        """Ensure writeup metadata schema accepts source_refs, verification_status, and verification_notes."""
        writeup = {
            "category": "crypto",
            "year": 2025,
            "event": "CSCV 2025",
            "challenge_name": "Test Challenge",
            "source_refs": ["https://ctftime.org/event/2085"],
            "verification_status": "verified",
            "verification_notes": "Direct writeup verified against public CTF archive."
        }
        errors = validate.validate_writeup_data(writeup, self.writeup_schema)
        self.assertEqual(errors, [], f"Expected 0 errors for writeup with provenance, got: {errors}")

    def test_writeup_verified_without_source_fails(self):
        """Ensure writeup marked as verified without source_refs fails validation."""
        writeup = {
            "category": "crypto",
            "year": 2025,
            "event": "CSCV 2025",
            "challenge_name": "Ghost Challenge",
            "verification_status": "verified",
            "source_refs": []
        }
        errors = validate.validate_writeup_data(writeup, self.writeup_schema)
        self.assertTrue(
            any("has verification_status='verified' but lacks non-empty source_refs" in e for e in errors),
            f"Expected error for verified writeup without source, got: {errors}"
        )

    def test_dangling_source_ref_fails(self):
        """Ensure dangling local source_ref paths are flagged for both cards and writeups."""
        card = {
            "schema_version": 1,
            "id": "misc.dangling-ref-card",
            "title": "Dangling Ref Test Card",
            "kind": "technique",
            "category": "misc",
            "tags": ["test"],
            "status": "active",
            "summary": "Card with dangling local source reference.",
            "signals": ["Some signal"],
            "technique": {"steps": ["Step 1"]},
            "source_refs": ["references/non_existent_reference_xyz.md"]
        }
        errors = validate.validate_card_data(card, self.schema)
        self.assertTrue(
            any("Dangling source_ref 'references/non_existent_reference_xyz.md'" in e for e in errors),
            f"Expected dangling source_ref error in card, got: {errors}"
        )

        writeup = {
            "category": "crypto",
            "year": 2025,
            "event": "CSCV 2025",
            "challenge_name": "Test Challenge",
            "source_refs": ["references/non_existent_writeup_source.md"],
            "verification_status": "partial"
        }
        w_errors = validate.validate_writeup_data(writeup, self.writeup_schema)
        self.assertTrue(
            any("Dangling source_ref 'references/non_existent_writeup_source.md'" in e for e in w_errors),
            f"Expected dangling source_ref error in writeup, got: {w_errors}"
        )

    def test_index_includes_hybrid_metadata(self):
        """Ensure generate_index_and_manifest indexes hybrid metadata from real schema v2 cards."""
        entries, manifest = generate_index_and_manifest()
        self.assertIn("supported_schemas", manifest)
        self.assertIn("schema_v2", manifest["supported_schemas"])
        self.assertIsInstance(entries, list)
        self.assertTrue(len(entries) > 0)

        # Select a real schema-v2 card from the repository
        target_card_id = "misc.ephemeral-instance-generation-safety"
        entry_map = {e["id"]: e for e in entries if "id" in e}
        self.assertIn(target_card_id, entry_map, f"Expected {target_card_id} in index entries")

        entry = entry_map[target_card_id]
        # Assert presence and accuracy of schema v2 hybrid fields
        self.assertIn("secondary_categories", entry)
        self.assertEqual(entry["secondary_categories"], ["pwn", "web"])
        self.assertIn("challenge_shapes", entry)
        self.assertIn("ephemeral-container", entry["challenge_shapes"])
        self.assertIn("anti_automation_signals", entry)
        self.assertIn("container-timeout", entry["anti_automation_signals"])
        self.assertIn("statefulness_level", entry)
        self.assertEqual(entry["statefulness_level"], "high")
        self.assertIn("remote_local_asymmetry", entry)
        self.assertTrue(entry["remote_local_asymmetry"])
        self.assertIn("instance_type", entry)
        self.assertEqual(entry["instance_type"], "ephemeral")
        self.assertIn("generation_sensitive", entry)
        self.assertTrue(entry["generation_sensitive"])

if __name__ == "__main__":
    unittest.main()
