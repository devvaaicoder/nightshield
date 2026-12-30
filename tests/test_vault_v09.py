"""Regression for bounded local aggregate-only evidence storage."""
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch

from nightshield import vault

PLAN = "a" * 64


class VaultV09Tests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "nightshield"

    def tearDown(self):
        self.tmp.cleanup()

    def new(self, project="clubsnight", environment="LAB"):
        return vault.Vault(self.root, project, environment)

    def test_severity_sanitized_tool_aggregates(self):
        report = {"kind":"external", "format":"nuclei-jsonl", "counts":{
            "nuclei.severity.info": 1, "nuclei.severity.low": 2,
            "nuclei.severity.medium": 3, "nuclei.severity.high": 4,
            "nuclei.severity.critical": 5, "nuclei.severity.unknown": 6,
            "nuclei.severity.super_critical": 100, "token-secret": 200,
            "sarif.level.error": 7, "nmap.port.open": 8,
        }}
        self.assertEqual(vault.classify(report), {
            "S0":1, "S1":2, "S2":3, "S3":4, "S4":5, "S5":0, "unknown":13})
        self.assertNotIn("token-secret", vault.sanitize(report)["counts"])

    def test_review_indicators_unconfirmed(self):
        report = {"kind":"source-review", "counts":{
            "source.cookie_secure_false_review":2,
            "source.cookie_httponly_false_review":3,
            "source.oauth_callback_reference":20,
            "source.host_control_reference":10,
        }}
        clean = vault.sanitize(report)
        self.assertEqual(clean["counts"]["source.oauth_callback_reference"],20)
        self.assertEqual(vault.classify(report)["unknown"],5)
        self.assertEqual(vault.classify(report)["S4"],0)
        self.assertEqual(vault.classify({"kind":"sql-check","failed":3})["unknown"],3)

    def test_checkpoint_export_private_redacted(self):
        v = self.new()
        v.checkpoint("running", [], 2, plan_id=PLAN)
        report = {"kind":"external", "format":"nuclei-jsonl", "raw":"TOKEN-123",
                  "matched-at":"https://secret.invalid/private",
                  "counts":{"nuclei.severity.high":2, "TOKEN-123":999},
                  "findings":[{"payload":"TOKEN-123"}]}
        self.assertEqual(v.record("step-01",report)["S3"],2)
        v.checkpoint("running",["step-01"],2,plan_id=PLAN)
        v.record("step-02",{"kind":"web","status":200,
             "origin":"https://secret.invalid", "findings":["http.csp_missing","TOKEN-123"],
             "cookies":{"missing_secure":1,"secret":"TOKEN-123"}})
        v.checkpoint("complete",["step-01","step-02"],2,plan_id=PLAN)
        body = v.summary()
        self.assertEqual(body["status"],"complete")
        self.assertEqual(body["severity"]["S3"],2)
        self.assertEqual(body["severity"]["S0"],1)
        for fmt in ("md","csv","json"):
            self.assertTrue(v.export(fmt).is_file())
        for p in v.path.rglob("*"):
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(p.stat().st_mode),0o700 if p.is_dir() else 0o600)
            if p.is_file():
                text = p.read_text()
                self.assertNotIn("TOKEN-123",text)
                self.assertNotIn("secret.invalid",text)
        self.assertEqual(v.load_checkpoint()["completed_steps"],["step-01","step-02"])
        self.assertEqual(v.load_checkpoint()["plan_id"],PLAN)

    def test_session_checklist_only_aggregate(self):
        report = {"kind":"session-checklist","checks":[
            {"id":"redirect","requirement":"secret endpoint","status":"NOT_TESTED"},
            {"id":"oauth","requirement":"secret credential","status":"NOT_TESTED"},
            {"id":"oauth","status":"NOT_TESTED"},
            {"id":"custom-secret","status":"NOT_TESTED"}]}
        clean = vault.sanitize(report)
        self.assertEqual(clean["metrics"]["not_tested"],2)
        self.assertNotIn("secret",json.dumps(clean))
        v = self.new()
        v.record("step-01", report)
        self.assertEqual(v.recorded_steps(),("step-01",))
        self.assertEqual(v.summary()["status"],"partial")

    def test_isolated_resume_and_missing_path(self):
        v = self.new()
        v.checkpoint("running",[],2,plan_id=PLAN)
        v.record("step-01",{"kind":"sql-check","checks":5,"failed":0})
        # Crash between durable evidence and checkpoint; resume sees the record.
        recovered = vault.Vault(self.root,"clubsnight","LAB",v.mission_id,resume=True)
        self.assertEqual(recovered.load_checkpoint()["completed_steps"],[])
        self.assertEqual(recovered.recorded_steps(),("step-01",))
        recovered.checkpoint("partial",["step-01"],2,plan_id=PLAN)
        with self.assertRaises(ValueError):
            recovered.checkpoint("running",[],2,plan_id=PLAN)
        with self.assertRaises(ValueError):
            recovered.checkpoint("running",["step-01"],2,plan_id="b"*64)
        with self.assertRaises(ValueError):
            recovered.record("step-01",{"kind":"sql-check","checks":5,"failed":0})
        with self.assertRaises(ValueError):
            vault.Vault(self.root,"swink","LAB",v.mission_id,resume=True)
        self.assertFalse((self.root/"vault"/"swink").exists())
        with self.assertRaises(ValueError):
            vault.Vault(self.root,"clubsnight","LAB","missing",resume=True)
        self.assertFalse((self.root/"vault"/"clubsnight"/"LAB"/"missing").exists())

    def test_corrupt_checksum_fails_closed(self):
        v = self.new()
        v.checkpoint("running", [], 1, plan_id=PLAN)
        v.record("step-01", {"kind":"sql-check","checks":3})
        path = v.evidence/"step-01.json"
        doc = json.loads(path.read_text())
        doc["body"]["report"]["metrics"]["checks"] = 500
        path.write_text(json.dumps(doc))
        with self.assertRaises(ValueError):
            v.recorded_steps()
        with self.assertRaises(ValueError):
            v.summary("partial")

    def test_invalid_plan_or_completed_claim(self):
        v = self.new()
        with self.assertRaises(ValueError):
            v.checkpoint("running",[],2,plan_id="secret")
        with self.assertRaises(ValueError):
            v.checkpoint("running",["unwritten"],2,plan_id=PLAN)
        with self.assertRaises(ValueError):
            v.checkpoint("complete",[],2,plan_id=PLAN)
        with self.assertRaises(ValueError):
            v.summary("complete")

    def test_path_traversal_and_symlink(self):
        for project, env in (("../outside","LAB"),("clubsnight","../LAB"),("ClubsNight","LAB")):
            with self.assertRaises(ValueError):
                vault.Vault(self.root,project,env)
        v = self.new()
        outside = Path(self.tmp.name)/"outside.txt"
        outside.write_text("untouched")
        (v.evidence/"step-01.json").symlink_to(outside)
        with self.assertRaises(ValueError):
            v.record("step-01",{"kind":"sql-check","checks":3})
        self.assertEqual(outside.read_text(),"untouched")
        with self.assertRaises(ValueError):
            v.record("../outside",{})
        with self.assertRaises(ValueError):
            vault.Vault(self.root,"clubsnight","LAB","../outside")

    def test_limits_and_no_duplicate(self):
        v = self.new()
        v.record("step-01",{"kind":"web","status":200})
        with patch.object(vault,"MAX_RECORDS",1):
            with self.assertRaises(ValueError):
                v.record("step-02",{"kind":"web","status":200})
        with self.assertRaises(ValueError):
            v.record("step-01",{"kind":"web","status":200})
        self.assertEqual(v.recorded_steps(),("step-01",))
        self.assertEqual(vault.classify({"kind":"external","counts":{
            "nuclei.severity.medium":True,"nuclei.severity.critical":10**12}})["S4"],0)

    def test_pending_file_does_not_count_as_completed(self):
        v = self.new()
        v.checkpoint("running",[],1,plan_id=PLAN)
        orphan = v.evidence/".pending-stopped.tmp"
        orphan.write_bytes(b"incomplete")
        orphan.chmod(0o600)
        self.assertEqual(v.recorded_steps(),())
        self.assertEqual(v.summary()["evidence_count"],0)

if __name__ == "__main__":
    unittest.main()
