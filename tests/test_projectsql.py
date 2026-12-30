import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from nightshield import cli, projectsql


class ProjectTests(unittest.TestCase):
    def test_default_coverage(self):
        r = projectsql.check()
        self.assertEqual((r["queries"], r["checks"], r["failed"]), (12, 65, 0))
        self.assertEqual(r["suites"]["clubsnight"]["queries"], 7)
        self.assertEqual(r["suites"]["swink"]["queries"], 5)

    def test_fresh_fixtures(self):
        for name in ("clubsnight", "swink", "demo"):
            first = projectsql.check(name)
            self.assertEqual(list(first["suites"]), [name])
            self.assertEqual(first["status"], "PASS")
            self.assertEqual(first, projectsql.check(name))

    def test_drift_blocks_run(self):
        case = projectsql.CASES["swink"]
        with tempfile.TemporaryDirectory() as tmp, patch.object(cli, "result") as output:
            path = Path(tmp) / case["path"]
            path.parent.mkdir(parents=True)
            source = "\n".join(f'env.DB.prepare(`{sql}`).bind({args})'
                               for _, sql, args in case["calls"].values())
            argv = ["sql-check", "--project", "swink", "--swink-root", tmp]
            path.write_text(source)
            self.assertEqual(cli.main(argv), 0)
            for old, new in [("cleanEmail,googleSub", "googleSub,cleanEmail"),
                             ("calls<3", "calls<4")]:
                path.write_text(source.replace(old, new))
                self.assertEqual(cli.main(argv), 2)
                suite = output.call_args.args[0]["suites"]["swink"]
                self.assertEqual((suite["source"], suite["queries"]), ("drift", 0))

    def test_wrong_scope(self):
        with self.assertRaises(ValueError):
            projectsql.check("clubsnight", swink_root=".")

    def test_missing_source(self):
        with tempfile.TemporaryDirectory() as tmp, self.assertRaises(ValueError):
            projectsql.check("clubsnight", clubsnight_root=tmp)

    def test_incorrect_result_or_invalid_statement_fails(self):
        calls = projectsql.CASES["clubsnight"]["calls"]
        for sql in ("SELECT 0 WHERE ? IS NOT NULL", "INVALID"):
            with patch.dict(calls, owner=[282, sql, "token"]), patch.object(cli, "result"):
                self.assertEqual(cli.main(["sql-check", "--project", "clubsnight"]), 2)
