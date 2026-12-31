import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tools import build_review
from repo_auditor.inspect_project import mask, text_review


class PublicEdition(unittest.TestCase):
    def categories(self, text):
        found = []
        text_review(text, lambda category, line: found.append(category))
        return found

    def test_sensitive_examples_are_still_detected(self):
        examples = [
            "github_" + "pat_" + "x" * 20,
            "gh" + "p_" + "x" * 20,
            "token" + "=example123",
            "password" + "=example123",
        ]
        for example in examples:
            with self.subTest(prefix=example[:2]):
                self.assertIn("Credential risk", self.categories(example))
                self.assertNotIn(example, mask(example))

    def test_unfinished_work_markers(self):
        for marker in ("TO" + "DO", "FIX" + "ME"):
            self.assertIn("Incomplete", self.categories("# " + marker + " later"))
            self.assertNotIn("Incomplete", self.categories("prefix" + marker))

    def test_optional_engine_requires_explicit_configuration(self):
        with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ):
            os.environ.pop("REPO_AUDITOR_BUILD", None)
            project = Path(folder) / "example"
            project.mkdir()
            output = project.parent / "review"
            scope = build_review.self_scope(project)
            with self.assertRaisesRegex(ValueError, "REPO_AUDITOR_BUILD"):
                build_review.review(project, output, scope, "python")
            self.assertFalse(output.exists())

    def test_source_launcher(self):
        import subprocess
        root = Path(__file__).resolve().parents[1]
        command = ([os.environ["COMSPEC"], "/d", "/c", "call", "Start Windows.cmd"]
                   if os.name == "nt" else ["sh", "Start Linux"])
        result = subprocess.run(command + ["--help"], cwd=root, capture_output=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(b"--reviewed", result.stdout)
