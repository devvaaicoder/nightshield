import json
import os
import tempfile
import unittest
from dataclasses import FrozenInstanceError
from pathlib import Path

from nightshield import projects


@unittest.skipUnless(os.name == "posix", "secure registry targets Linux/Termux")
class ProjectsV09Tests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name) / "state"

    def tearDown(self):
        self.temp.cleanup()

    def test_five_default_projects_have_no_scope_or_selection(self):
        table = projects.list_projects(self.root)
        self.assertEqual(set(table), set(projects.DEFAULT_PROJECTS))
        self.assertIsNone(projects.selected_project(self.root))
        for name, environments in table.items():
            self.assertEqual(set(environments), set(projects.ENVIRONMENTS))
            self.assertTrue(all(not value for value in environments.values()))
            for environment in projects.ENVIRONMENTS:
                self.assertEqual(projects.snapshot(name, environment, self.root).request_budget, 0)

    def test_config_is_independent_and_persists(self):
        projects.add_project("another-site", self.root)
        projects.select_project("another-site", self.root)
        target = projects.set_environment("another-site", "PROD", "https://EXAMPLE.com/a", self.root)
        self.assertEqual(target, "https://example.com/a")
        projects.set_environment("another-site", "STG", "https://stage.example.com", self.root)
        projects.set_environment("swink", "PROD", "https://swink.example.com", self.root)
        data = projects.list_projects(self.root)
        self.assertEqual(projects.selected_project(self.root), "another-site")
        self.assertEqual(data["another-site"]["PROD"], "https://example.com/a")
        self.assertEqual(data["another-site"]["STG"], "https://stage.example.com/")
        self.assertEqual(data["swink"]["PROD"], "https://swink.example.com/")
        self.assertEqual(data["clubsnight"]["PROD"], "")
        projects.set_environment("another-site", "PROD", "", self.root)
        self.assertFalse(projects.snapshot("another-site", "PROD", self.root).network_allowed)

    def test_environment_never_guessed_and_scope_exact(self):
        projects.set_environment("clubsnight", "STG", "https://prod.example.com/health", self.root)
        policy = projects.snapshot("clubsnight", "STG", self.root)
        self.assertEqual(policy.environment, "STG")
        self.assertEqual(policy.request_budget, 1)
        self.assertEqual(policy.timeout_seconds, 10)
        self.assertIs(policy.as_dict()["redirects"], False)
        self.assertIs(policy.as_dict()["credentials"], False)
        for mismatch in ("https://prod.example.com", "https://prod.example.com/other", "https://Prod.example.com/health", "", None):
            with self.assertRaises(ValueError):
                policy.confirm_target(mismatch)
        self.assertEqual(policy.confirm_target("https://prod.example.com/health"), policy.target)
        self.assertIs(policy.assert_current(self.root), policy)
        with self.assertRaises(FrozenInstanceError):
            policy.target = "https://another.example.com"
        projects.set_environment("clubsnight", "STG", "", self.root)
        with self.assertRaises(ValueError):
            policy.assert_current(self.root)

    def test_environment_policy_disallows_network_without_scope(self):
        for environment in ("OFF", "SRC"):
            with self.assertRaises(ValueError):
                projects.set_environment("clubsnight", environment, "https://example.com", self.root)
            policy = projects.snapshot("clubsnight", environment, self.root)
            with self.assertRaises(ValueError):
                policy.confirm_target("")
            self.assertIs(policy.as_dict()["method"], None)
        for environment in ("PROD", "STG", "DEV"):
            for url in ("http://127.0.0.1", "https://127.0.0.1", "https://127.1", "https://0x7f.1", "https://169.254.169.254", "https://224.0.0.1", "https://192.168.1.1", "https://localhost", "https://some.local", "https://some.internal", "https://example.com/?token=x"):
                with self.subTest(environment=environment, url=url):
                    with self.assertRaises(ValueError):
                        projects.set_environment("clubsnight", environment, url, self.root)
        for url in ("https://example.com", "https://127.1", "http://10.0.0.1", "https://192.168.1.1"):
            with self.assertRaises(ValueError):
                projects.set_environment("clubsnight", "LAB", url, self.root)
        self.assertEqual(projects.set_environment("clubsnight", "LAB", "http://localhost:8080/health", self.root), "http://127.0.0.1:8080/health")
        self.assertEqual(projects.set_environment("clubsnight", "LAB", "http://[::1]:8080", self.root), "http://[::1]:8080/")
        self.assertEqual(projects.snapshot("clubsnight", "LAB", self.root).request_budget, 1)
        with self.assertRaises(ValueError):
            projects.snapshot("clubsnight", "production", self.root)

    def test_delete_preserves_evidence_and_retires_identifier(self):
        projects.add_project("client", self.root)
        projects.select_project("client", self.root)
        file = self.root / "vault" / "client" / "LAB" / "mission" / "evidence.json"
        file.parent.mkdir(parents=True)
        file.write_text("sentinel")
        projects.delete_project("client", self.root)
        self.assertEqual(file.read_text(), "sentinel")
        self.assertIsNone(projects.selected_project(self.root))
        self.assertNotIn("client", projects.list_projects(self.root))
        with self.assertRaises(ValueError):
            projects.add_project("client", self.root)
        with self.assertRaises(ValueError):
            projects.snapshot("client", "LAB", self.root)

    def test_legacy_profiles_remain_separate(self):
        self.root.mkdir()
        old = self.root / "profiles.json"
        old.write_text(json.dumps({"clubsnight": "https://example.com/"}))
        self.assertEqual(projects.snapshot("clubsnight", "PROD", self.root).target, "")
        projects.set_environment("clubsnight", "PROD", "https://example.org/", self.root)
        self.assertEqual(json.loads(old.read_text())["clubsnight"], "https://example.com/")

    def test_private_storage_and_invalid_identifiers(self):
        for bad in ("../client", "client/a", "UPPER", "", "dot..", None):
            with self.assertRaises(ValueError):
                projects.add_project(bad, self.root)
        projects.add_project("client", self.root)
        folder = self.root / "projects"
        path = folder / "registry.json"
        self.assertEqual(folder.stat().st_mode & 0o777, 0o700)
        self.assertEqual(self.root.stat().st_mode & 0o777, 0o700)
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertTrue((folder / "registry.lock").is_file())
        self.assertEqual((folder / "registry.lock").stat().st_mode & 0o777, 0o600)
        self.assertFalse(list(folder.glob(".pending-*")))

    def test_symlink_directories_and_files_refused(self):
        self.root.mkdir()
        external = Path(self.temp.name) / "external"
        external.mkdir()
        (self.root / "projects").symlink_to(external, target_is_directory=True)
        with self.assertRaises((ValueError, OSError)):
            projects.list_projects(self.root)
        (self.root / "projects").unlink()
        (self.root / "projects").mkdir()
        other = external / "other"
        other.write_text("not registry")
        (self.root / "projects" / "registry.json").symlink_to(other)
        with self.assertRaises((ValueError, OSError)):
            projects.list_projects(self.root)
        self.assertEqual(other.read_text(), "not registry")

    def test_registry_hardlink_and_fifo_refused(self):
        self.root.mkdir()
        folder = self.root / "projects"
        folder.mkdir()
        other = self.root / "other"
        other.write_text("not registry")
        reg = folder / "registry.json"
        os.link(other, reg)
        with self.assertRaises(ValueError):
            projects.list_projects(self.root)
        reg.unlink()
        os.mkfifo(reg)
        with self.assertRaises(ValueError):
            projects.list_projects(self.root)

    def test_bad_registry_fails_closed_and_does_not_reset(self):
        projects.add_project("client", self.root)
        reg = self.root / "projects" / "registry.json"
        duplicate = '{"version":1,"version":1,"selected":null,"projects":{},"retired":[]}'
        for malformed in (duplicate, "{", '{"version":1,"selected":null,"projects":{"x":{"OFF":"https://x"}},"retired":[]}'):
            reg.write_text(malformed)
            with self.assertRaises(ValueError):
                projects.add_project("fallback", self.root)
            self.assertEqual(reg.read_text(), malformed)


if __name__ == "__main__":
    unittest.main()
