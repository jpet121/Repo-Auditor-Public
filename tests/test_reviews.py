import unittest
from repo_auditor.inspect_project import text_review
from repo_auditor.privacy import apply_reviews, CONTEXT


class Reviews(unittest.TestCase):
    def test_marker_in_string_before_comment(self):
        found = []
        marker = "TO" + "DO"
        text_review(f'x = "{marker}"\n# {marker} later', lambda *a: found.append(a), "code.py")
        self.assertEqual(found, [("Incomplete", 2)])

    def test_exact_review_only(self):
        for digest, key, reason, accepted in [
            ("a", "id", "sample", True), ("b", "id", "sample", False),
            ("a", "other", "sample", False), ("a", "id", "", False),
        ]:
            item = dict(id="id", path="a.py", category="Credential risk", reason_code="assignment")
            data = dict(files={"a.py": {"sha256": "a"}}, findings=[item])
            apply_reviews(data, {key: dict(sha256=digest, reason=reason)})
            self.assertEqual(item["category"], CONTEXT if accepted else "Credential risk")
            if accepted:
                self.assertEqual(item["original_category"], "Credential risk")
