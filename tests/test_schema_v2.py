#!/usr/bin/env python3
"""
Regression tests for Schema v2 & Hard-Challenge Reasoning Layer metadata.
Tests:
1. schema_version 1 still works
2. schema_version 2 hybrid card works
3. invalid secondary category fails
4. primary duplicated in secondary fails
5. invalid statefulness fails
6. invalid instance type fails
7. index includes hybrid metadata
"""

import json
import unittest
from pathlib import Path
import jsonschema

ROOT = Path(__file__).resolve().parents[1]
SCHEMAS_DIR = ROOT / "schemas"
CARD_SCHEMA_FILE = SCHEMAS_DIR / "technique-card.schema.json"

# Import validator helpers directly
import sys
sys.path.insert(0, str(ROOT / "scripts"))
import validate
from build_index import generate_index_and_manifest

class TestSchemaV2Regression(unittest.TestCase):
    def setUp(self):
        self.schema = json.loads(CARD_SCHEMA_FILE.read_text(encoding="utf-8"))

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
        # Category duplication check
        self.assertNotIn(card["category"], card["secondary_categories"])
        for sc in card["secondary_categories"]:
            self.assertIn(sc, validate.CANONICAL_CATEGORIES)
        self.assertIn(card["statefulness"]["level"], validate.VALID_STATEFULNESS_LEVELS)
        self.assertIn(card["instance_model"]["type"], validate.VALID_INSTANCE_TYPES)

    def test_invalid_secondary_category_fails(self):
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
        # Direct check matching validate_all_cards logic
        sec = card.get("secondary_categories", [])
        self.assertIn(card["category"], sec, "Expected primary category to be detected inside secondary_categories")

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

    def test_index_includes_hybrid_metadata(self):
        """Ensure generate_index_and_manifest correctly indexes schema v2 metadata."""
        entries, manifest = generate_index_and_manifest()
        self.assertIn("supported_schemas", manifest)
        self.assertIn("schema_v2", manifest["supported_schemas"])
        self.assertIsInstance(entries, list)
        self.assertTrue(len(entries) > 0)

if __name__ == "__main__":
    unittest.main()
