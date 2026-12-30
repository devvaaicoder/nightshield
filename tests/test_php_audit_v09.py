import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from nightshield import php_audit


class PhpAuditV09Tests(unittest.TestCase):
    @staticmethod
    def file(root, path, text):
        p = root / path
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
        return p

    def test_laravel_selected_source_and_redacted_lock_metadata(self):
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            self.file(root, "config/app.php", """<?php return ['debug'=>env('APP_DEBUG', true)];""")
            self.file(root, "config/session.php", """<?php return ['secure'=>false,'http_only'=>false,'same_site'=>'none'];""")
            self.file(root, "routes/web.php", """<?php Route::get('/private-sentinel', function() {})->middleware('auth');""")
            self.file(root, "bootstrap/app.php", """<?php withMiddleware(function($middleware) {
              $middleware->validateCsrfTokens(except: ['/private-sentinel']); });""")
            self.file(root, "app/Http/Middleware/VerifyCsrfToken.php", """<?php
                class VerifyCsrfToken extends Framework\\VerifyCsrfToken {
                    protected $except = ['/private-sentinel']; }""")
            self.file(root, "app/Controller.php", """<?php $q = DB::select('REVIEW-SENTINEL', []);
                $r = DB::raw('REVIEW-SENTINEL'); $request->validate([]); $request->file('photo');
                $p = $pdo->prepare('REVIEW-SENTINEL'); echo $x;""")
            self.file(root, "resources/views/page.blade.php", """@csrf {!! $value !!}""")
            self.file(root, "composer.lock", json.dumps({"packages": [
                {"name": "laravel/framework", "version": "12.1.0"},
                {"name": "private/sentinel", "version": "dev-secret-sentinel"},
                {"name": "private/sentinel", "version": "1.0.0"},
            ], "packages-dev": [{"name": "testing/framework", "version": "v1.0.0"}]}))
            with mock.patch("subprocess.Popen", side_effect=AssertionError("executed")), \
                 mock.patch("subprocess.run", side_effect=AssertionError("executed")), \
                 mock.patch("socket.create_connection", side_effect=AssertionError("network")):
                report = php_audit.audit(root)
            self.assertEqual(report["kind"], "php-audit")
            self.assertEqual(report["validation"], "SUSPECTED")
            self.assertFalse(report["incomplete"])
            self.assertEqual(report["files_scanned"], 8)
            counts = report["counts"]
            for key in ("php.debug_enabled_default_review", "php.session_secure_false_review",
                        "php.session_httponly_false_review", "php.session_samesite_none_review",
                        "php.middleware_reference", "php.auth_reference", "php.route_reference",
                        "php.raw_query_review", "php.upload_handling_review", "php.validation_reference",
                        "php.unescaped_output_review", "php.unescaped_blade_review",
                        "php.csrf_reference", "php.pdo_prepared_reference",
                        "php.composer_nonstandard_version_review", "php.composer_duplicate_package_review"):
                self.assertGreater(counts[key], 0, key)
            self.assertEqual(counts["php.csrf_exclusion_review"], 2)
            self.assertEqual(report["total_components"], 4)
            self.assertEqual(counts["php.composer_package_count"], 3)
            self.assertEqual(counts["php.composer_dev_package_count"], 1)
            self.assertEqual(counts["php.composer_laravel_framework_reference"], 1)
            value = json.dumps(report)
            for redacted in ("private-sentinel", "REVIEW-SENTINEL", "private/sentinel", "secret-sentinel", str(root)):
                self.assertNotIn(redacted, value)
            self.assertEqual(set(counts) - php_audit.REVIEW_LABELS - php_audit.INVENTORY_LABELS, set())

    def test_excluded_files_links_and_hardlinks_are_never_read(self):
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            sentinel = "<?php return ['debug'=>true];"
            for target in (".env", "app/.env.php", "app/vendor/ignored.php", "app/credentials.php",
                           "config/database.php", "bootstrap/cache/config.php", "public/uploads/file.php",
                           "storage/file.php", "resources/not-views/ignored.php"):
                self.file(root, target, sentinel)
            good = self.file(root, "app/Foo.php", "<?php class Foo {}")
            outside = self.file(root, "rejected.php", sentinel)
            (root / "app" / "linked.php").symlink_to(outside)
            os.link(outside, root / "app" / "hardlinked.php")
            (root / "routes").symlink_to(root / "app", target_is_directory=True)
            self.file(root, "composer.lock", '{"packages": []}')
            real_read = php_audit._read
            seen = []
            def audit_read(fd, name, limit, dev):
                seen.append(name)
                return real_read(fd, name, limit, dev)
            with mock.patch.object(php_audit, "_read", side_effect=audit_read):
                result = php_audit.audit(root)
            self.assertNotIn("php.debug_enabled_default_review", result["counts"])
            self.assertEqual(result["files_scanned"], 2)  # lock + Foo
            self.assertTrue(result["incomplete"])
            self.assertNotIn("linked.php", seen)
            for rejected in ("credentials.php", "database.php", "config.php", "ignored.php", ".env.php", "file.php"):
                self.assertNotIn(rejected, seen)
            self.assertTrue(good.exists())

    def test_bounds_and_invalid_lock_are_not_clean_passes(self):
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            self.file(root, "composer.lock", "broken-json")
            self.file(root, "app/big.php", "x" * 1024)
            self.file(root, "app/one.php", "<?php")
            self.file(root, "app/two.php", "<?php")
            with mock.patch.object(php_audit, "MAX_FILE_BYTES", 32), \
                 mock.patch.object(php_audit, "MAX_TOTAL_BYTES", 128):
                r = php_audit.audit(root)
            self.assertTrue(r["incomplete"])
            self.assertIn("php.composer_lock_invalid_review", r["counts"])
            self.assertLessEqual(r["bytes"], 128)
            self.assertGreater(r["files_skipped"], 0)
            with mock.patch.object(php_audit, "MAX_FILES", 1):
                r = php_audit.audit(root)
            self.assertTrue(r["incomplete"])
            self.assertLessEqual(r["files_scanned"], 1)

    def test_clean_review_does_not_claim_validated(self):
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            self.file(root, "composer.lock", '{"packages": []}')
            self.file(root, "routes/web.php", "<?php Route::get('/ordinary', function() {});")
            report = php_audit.audit(root)
            self.assertEqual(report["validation"], "NOT_TESTED")
            self.assertNotIn("vulnerability", report)
            self.assertIn("php.route_reference", report["counts"])

    def test_linked_project_root_refused(self):
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            (root/"real").mkdir()
            (root/"link").symlink_to(root/"real", target_is_directory=True)
            with self.assertRaises(ValueError):
                php_audit.audit(root/"link")

    def test_composer_audit_aggregate_redaction_and_unknown_severity(self):
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            p = self.file(root, "report.json", json.dumps({
                "advisories": {"private/package": [
                    {"severity": "HIGH", "advisoryId": "SECRET-CVE-1", "link": "https://private.example/token"},
                    {"severity": "critical"},
                    {"severity": "custom-secret"},
                    {},
                ]},
                "abandoned": {"old/package": "new/package"},
                "ignored-advisories": {"ignored/package": [{"severity": "low"}]},
                "unreachable-repositories": ["https://private.example/repo"],
            }))
            with mock.patch("subprocess.run", side_effect=AssertionError("executed")), \
                 mock.patch("socket.create_connection", side_effect=AssertionError("network")):
                r = php_audit.composer_audit_report(p)
            self.assertEqual(r["counts"], {
                "composer.severity.high": 1, "composer.severity.critical": 1,
                "composer.severity.unknown": 2, "composer.abandoned_review": 1,
                "composer.ignored_advisory_review": 1, "composer.unreachable_repository_review": 1,
            })
            self.assertEqual(r["entries"], 4)
            self.assertEqual(r["validation"], "SUSPECTED")
            self.assertFalse(r["scope_verified"])
            self.assertTrue(r["incomplete"])
            value = json.dumps(r)
            for redacted in ("private/package", "SECRET-CVE-1", "private.example", "custom-secret", "old/package"):
                self.assertNotIn(redacted, value)
            self.assertFalse(set(r["counts"]) - php_audit.COMPOSER_LABELS)

    def test_composer_empty_malformed_and_links(self):
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            p = self.file(root, "report.json", '{"advisories":[],"abandoned":[]}')
            r = php_audit.composer_audit_report(p)
            self.assertEqual(r["validation"], "NOT_TESTED")
            self.assertTrue(r["incomplete"])
            linked = root / "symlink.json"
            linked.symlink_to(p)
            with self.assertRaises(ValueError):
                php_audit.composer_audit_report(linked)
            hard = root / "hard.json"
            os.link(p, hard)
            with self.assertRaises(ValueError):
                php_audit.composer_audit_report(p)
            hard.unlink()
            for credential_name in ("auth.json", "composer-auth.json"):
                cred = self.file(root, credential_name, '{"advisories":[]}')
                with mock.patch.object(php_audit, "_read", side_effect=AssertionError("read credential")):
                    with self.assertRaises(ValueError):
                        php_audit.composer_audit_report(cred)
            p.write_text('{"advisories":{"pkg":{"severity":"high"}}}')
            with self.assertRaises(ValueError):
                php_audit.composer_audit_report(p)


if __name__ == "__main__":
    unittest.main()
