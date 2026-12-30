import json
import tempfile
import unittest
from pathlib import Path
from nightshield import artex_evidence, importers, registry, vault

class ArtexEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "aggregate.json"

    def put(self, body):
        self.path.write_text(json.dumps(body), encoding="utf-8")

    def test_normalized_counts_and_vault(self):
        self.put({"schema": artex_evidence.SCHEMA, "counts": {"high": 2, "low": 1}})
        report = importers.import_report("artex-evidence-json", self.path)
        self.assertEqual(report["entries"], 3)
        self.assertEqual(report["counts"]["artex.evidence.severity.high"], 2)
        self.assertFalse(report["scope_verified"])
        self.assertEqual(report["status"], "UNVERIFIED")
        safe = vault.sanitize(report)
        self.assertEqual(safe["format"], "artex-evidence-json")
        self.assertEqual(safe["counts"]["artex.evidence.severity.high"], 2)
        self.assertNotIn(str(self.path), json.dumps(safe))
        self.assertEqual(registry.get_engine("artex-evidence")["request_budget"], 0)
        self.assertEqual(registry.get_engine("artex-baarai")["installation_status"], "quarantined")
        self.assertEqual(registry.get_engine("artex-hylix")["installation_status"], "quarantined")

    def test_reject_nonaggregate_input(self):
        for invalid in (
            {"schema": artex_evidence.SCHEMA, "counts": {"high": 1}, "details": "private"},
            {"schema": artex_evidence.SCHEMA, "counts": {"unknown-key": 1}},
            {"schema": artex_evidence.SCHEMA, "counts": {"high": True}},
            {"schema": artex_evidence.SCHEMA, "counts": {"low": -1}},
            {"schema": artex_evidence.SCHEMA, "counts": {"high": 1_000_000, "low": 1}},
            {"schema": "unknown", "counts": {}},
            {"schema": artex_evidence.SCHEMA, "counts": []},
        ):
            with self.subTest(invalid=invalid):
                self.put(invalid)
                with self.assertRaises(ValueError):
                    artex_evidence.review(self.path)
        self.path.write_text('{"schema":"nightshield-artex-evidence-v1","counts":{"high":1,"high":2}}')
        with self.assertRaises(ValueError):
            artex_evidence.review(self.path)
        self.path.write_bytes(b"x" * (artex_evidence.MAX_BYTES + 1))
        with self.assertRaises(ValueError):
            artex_evidence.review(self.path)

    def test_reject_target_scope_assertion(self):
        self.put({"schema": artex_evidence.SCHEMA, "counts": {}})
        with self.assertRaises(ValueError):
            importers.import_report("artex-evidence-json", self.path, "https://example.invalid")

if __name__ == "__main__":
    unittest.main()
