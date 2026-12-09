"""Tests for single-source AI rule synchronization and twin validation."""

import importlib.util
import json
import re
import shutil
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS_DIR = REPO_ROOT / ".github" / "scripts"
AI_RULES_PATH = REPO_ROOT / ".github" / "ai-rules.md"
FLEET_RULES_PATH = REPO_ROOT / ".github" / "fleet-rules.md"
TWINS_JSON_PATH = REPO_ROOT / ".github" / "twins.json"


def _load_script(name):
    """Load a Python module from .github/scripts by stem name."""
    # Resolve the script path and load it via importlib because .github is not a package.
    path = SCRIPTS_DIR / f"{name}.py"
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestSyncFleetFiles(unittest.TestCase):
    """Verify generic single-source rules and synced harness loaders."""

    def test_canonical_rules_have_no_harness_brand_names(self):
        """Canonical rule files stay harness-agnostic with zero tool brand names."""
        # Scan both canonical rule files for forbidden harness brand mentions.
        pattern = re.compile(r"\b(copilot|claude|gemini|antigravity|agy)\b", re.IGNORECASE)
        for path in (AI_RULES_PATH, FLEET_RULES_PATH):
            text = path.read_text(encoding="utf-8")
            self.assertEqual(pattern.findall(text), [], f"{path.name} contains harness brand names")

    def test_sync_generates_copilot_instructions_and_loaders(self):
        """sync_fleet_files copies loaders and generates byte-identical copilot-instructions.md."""
        # Load the sync script and prepare a temporary fake spoke repo.
        sync_mod = _load_script("sync_fleet_files")
        with tempfile.TemporaryDirectory() as td:
            spoke = Path(td) / "ab"
            spoke.mkdir()
            (spoke / "AGENTS.md").write_text("# ab\n", encoding="utf-8")

            # Run the sync against the temporary spoke checkout.
            rc = sync_mod.main(["--src", str(REPO_ROOT), "--dest-root", td, "--repos", "ab"])
            self.assertEqual(rc, 0)

            # Confirm canonical ai-rules.md and both generated loaders match verbatim.
            expected_ai = AI_RULES_PATH.read_text(encoding="utf-8")
            self.assertEqual((spoke / ".github" / "ai-rules.md").read_text(encoding="utf-8"), expected_ai)
            self.assertEqual((spoke / ".github" / "copilot-instructions.md").read_text(encoding="utf-8"), expected_ai)
            self.assertEqual((spoke / ".agents" / "rules" / "ai-rules.md").read_text(encoding="utf-8"), expected_ai)

            # Confirm skills.json is synced and no CLAUDE.md or GEMINI.md is shipped (prevents double-loading).
            self.assertEqual(
                (spoke / ".agents" / "skills.json").read_text(encoding="utf-8"),
                (REPO_ROOT / ".agents" / "skills.json").read_text(encoding="utf-8"),
            )
            skills_cfg = json.loads((spoke / ".agents" / "skills.json").read_text(encoding="utf-8"))
            self.assertEqual(skills_cfg["entries"][0]["path"], ".claude/skills")
            self.assertFalse((REPO_ROOT / "CLAUDE.md").exists(), "lm must not ship CLAUDE.md (double-loads in CLI)")
            self.assertFalse((REPO_ROOT / "GEMINI.md").exists(), "lm must not ship GEMINI.md (double-loads in CLI)")
            self.assertFalse((spoke / "CLAUDE.md").exists())
            self.assertFalse((spoke / "GEMINI.md").exists())

            # Confirm AGENTS.md contains the synced fleet-rules block.
            agents_text = (spoke / "AGENTS.md").read_text(encoding="utf-8")
            self.assertIn("<!-- fleet-rules:begin", agents_text)
            self.assertIn("# Lab Manager fleet rules", agents_text)

    def test_check_twins_fails_on_copilot_instructions_drift(self):
        """check_twins reports an error if a generated loader drifts from ai-rules.md."""
        # Build a temporary lm checkout with intentionally modified copilot-instructions.md.
        twins_mod = _load_script("check_twins")
        twins_data = json.loads(TWINS_JSON_PATH.read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as td:
            gh = Path(td) / ".github"
            gh.mkdir()
            ag_rules = Path(td) / ".agents" / "rules"
            ag_rules.mkdir(parents=True)
            shutil.copyfile(AI_RULES_PATH, gh / "ai-rules.md")
            shutil.copyfile(AI_RULES_PATH, ag_rules / "ai-rules.md")
            (gh / "copilot-instructions.md").write_text("# drifted\n", encoding="utf-8")

            # Verify check_twins flags the same-repo byte pair as a hard error.
            errors, _warnings = twins_mod.check(twins_data, "lm", td, "dev")
            self.assertTrue(
                any("ai-rules.md generated loaders" in e for e in errors),
                f"Expected ai-rules.md drift error, got: {errors}",
            )


if __name__ == "__main__":
    unittest.main()
