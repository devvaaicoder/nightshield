import json
import pathlib
import tempfile
import unittest
from unittest import mock

from nightshield import registry, tools, importers


class RegistryV09Tests(unittest.TestCase):
    def test_registry_matches_all_existing_parsers_and_modes(self):
        with tempfile.TemporaryDirectory() as d:
            # Inventory is read-only, and no external process or network is started.
            absent = pathlib.Path(d) / "never-created"
            with mock.patch("subprocess.Popen", side_effect=AssertionError("executed")), \
                 mock.patch("subprocess.run", side_effect=AssertionError("executed")), \
                 mock.patch("nightshield.tools.trusted", side_effect=AssertionError("verified")), \
                 mock.patch("nightshield.web.audit", side_effect=AssertionError("network")):
                data = registry.catalog(absent)
            self.assertFalse(absent.exists())
        by_id = {item["id"]: item for item in data["engines"]}
        parsers = {p for e in by_id.values() if isinstance(e["report_parser"], list)
                   for p in e["report_parser"]}
        self.assertEqual(parsers, set(importers.FORMATS))
        for e in tools.GUI_TOOLS:
            self.assertIn("approved-gui", by_id[e]["manual_modes"])
        for e in tools.LOCAL_TOOLS:
            self.assertIn("approved-local-source", by_id[e]["manual_modes"])
        self.assertEqual(by_id["web"]["request_budget"], 1)
        self.assertNotIn("OFF", by_id["web"]["environment_compatibility"])
        self.assertNotIn("SRC", by_id["web"]["environment_compatibility"])
        for e in ("zap", "nmap", "nuclei", "subfinder", "trivy", "osv-scanner", "sarif"):
            self.assertEqual(by_id[e]["mission_modes"], ["offline-import"])
            self.assertEqual(by_id[e]["request_budget"], 0)
            self.assertEqual(by_id[e]["manual_modes"], [])
        for e in ("artex-baarai", "artex-hylix"):
            self.assertEqual(by_id[e]["modes"], ["unavailable"])
            self.assertEqual(by_id[e]["mission_modes"], [])
            self.assertEqual(by_id[e]["installation_status"], "quarantined")

    def test_detected_or_recorded_hash_is_not_verified(self):
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            f = root / "approved-tools.json"
            f.write_text(json.dumps({"burp": {"path": "/do-not-leak/private", "sha256": "a" * 64},
                                     "caido": {"path": "/do-not-leak/other", "sha256": "malformed"}}))
            with mock.patch("nightshield.registry.shutil.which", return_value="/do-not-leak/bin"):
                report = registry.catalog(root)
            engines = {e["id"]: e for e in report["engines"]}
            self.assertEqual(engines["burp"]["installation_status"], "approval-recorded-unverified")
            self.assertEqual(engines["burp"]["executable_sha256"], "a" * 64)
            self.assertFalse(engines["burp"]["binary_verified"])
            self.assertIsNone(engines["burp"]["last_verification"])
            self.assertIsNone(engines["burp"]["version"])
            self.assertEqual(engines["caido"]["installation_status"], "detected-unapproved")
            self.assertNotIn("do-not-leak", json.dumps(report))

    def test_malformed_and_symlink_approval_fail_closed(self):
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            path = root / "approved-tools.json"
            path.write_text("broken-json")
            self.assertEqual(registry.catalog(root)["approval_file_state"], "unreadable")
            path.unlink()
            external = root / "external.json"
            external.write_text('{"burp":{"sha256":"' + "a"*64 + '"}}')
            path.symlink_to(external)
            result = registry.catalog(root)
            self.assertEqual(result["approval_file_state"], "unreadable")
            self.assertFalse(next(x for x in result["engines"] if x["id"] == "burp")["approval_recorded"])

    def test_get_engine_does_not_share_mutable_metadata(self):
        first = registry.get_engine("nuclei")
        first["modes"].append("bogus")
        self.assertEqual(registry.get_engine("nuclei")["modes"], ["offline-import"])
        for invalid in ("unknown-tool", [], None):
            with self.assertRaises(ValueError):
                registry.get_engine(invalid)

    def test_local_source_review_fixed_count_and_redaction(self):
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d) / "sensitive-config.py"
            p.write_text(
                'SESSION_COOKIE_SECURE = False\n'
                'cookie = {"httpOnly": false, "sameSite": "None"}\n'
                'redirect_uri = "https://dont-retain.example/private?token=secret-sentinel"\n'
                'ALLOWED_HOSTS = ["dont-retain.example"]\n'
                'SESSION_TIMEOUT = 120\n'
            )
            with mock.patch("nightshield.web.audit", side_effect=AssertionError("network")):
                r = registry.source_review(p)
            self.assertEqual(r["counts"]["source.cookie_secure_false_review"], 1)
            self.assertEqual(r["counts"]["source.cookie_httponly_false_review"], 1)
            self.assertEqual(r["counts"]["source.cookie_samesite_none_review"], 1)
            self.assertEqual(r["counts"]["source.oauth_callback_reference"], 1)
            self.assertEqual(r["validation"], "SUSPECTED")
            self.assertNotIn("secret-sentinel", json.dumps(r))
            self.assertNotIn("dont-retain.example", json.dumps(r))
            self.assertNotIn("sensitive-config.py", json.dumps(r))

    def test_source_limits_and_no_false_pass(self):
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d) / "app.ts"
            p.write_text("const safe = true")
            self.assertEqual(registry.source_review(p)["validation"], "NOT_TESTED")
            link = p.with_name("linked.ts")
            link.symlink_to(p)
            with self.assertRaises(ValueError):
                registry.source_review(link)
            p.write_bytes(b"x" * (registry.MAX_SOURCE_REVIEW_BYTES + 1))
            with self.assertRaises(ValueError):
                registry.source_review(p)
            p.write_bytes(b"a\0b")
            with self.assertRaises(ValueError):
                registry.source_review(p)
            with self.assertRaises(ValueError):
                registry.source_review(pathlib.Path(d) / ".env")

    def test_session_review_scope_redaction_no_network(self):
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d) / "fixture.har"
            p.write_text(json.dumps({"log": {"entries": [{
                "request": {"url": "https://example.test/private?token=secret-sentinel"},
                "response": {"status": 200, "headers": [{"name": "Set-Cookie", "value": "session=secret-sentinel"}]}
            }, {
                "request": {"url": "https://outside.test/path"},
                "response": {"status": 200, "headers": [{"name": "Set-Cookie", "value": "other=secret-sentinel"}]}
            }]}}))
            with mock.patch("nightshield.web.audit", side_effect=AssertionError("network")):
                result = registry.session_review(p, "https://example.test")
            self.assertEqual(result["kind"], "session-review")
            self.assertEqual(result["processed"], 1)
            self.assertEqual(result["out_of_scope"], 1)
            self.assertTrue(result["scope_verified"])
            self.assertEqual(result["cookie_totals"]["missing_httponly"], 1)
            self.assertEqual(result["validation"], "SUSPECTED")
            for secret in ("secret-sentinel", "example.test", "outside.test", "fixture.har"):
                self.assertNotIn(secret, json.dumps(result))
            self.assertTrue(all(e["status"] == "NOT_TESTED" for e in result["checklist"]))
            link = pathlib.Path(d) / "linked.har"
            link.symlink_to(p)
            with self.assertRaises(ValueError):
                registry.session_review(link)

    def test_manual_checklist_has_no_claim_of_validation(self):
        r = registry.session_checklist()
        self.assertGreaterEqual(len(r["checks"]), 8)
        self.assertEqual({e["status"] for e in r["checks"]}, {"NOT_TESTED"})


if __name__ == "__main__":
    unittest.main()
