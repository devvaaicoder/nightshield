import hashlib
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch
from nightshield import storage, supply, web, tools, cli, sqlcheck, importers


class Release(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.root = Path(d.name)

    def test_binding(self):
        r = sqlcheck.check()
        self.assertEqual((r["checks"], r["failed"]), (34, 0))

    def test_bad_lookup_fails_ci(self):
        with patch.object(sqlcheck, "lookup", return_value=[(0,)]), patch.object(cli,"result"):
            self.assertEqual(cli.main(["sql-check"]), 2)

    def test_target_change(self):
        with patch.object(storage, "profiles", return_value={"custom":"https://other.test/"}), patch.object(web,"audit") as audit:
            with self.assertRaises(ValueError):
                cli.run_web("custom",True,"https://first.test/")
            audit.assert_not_called()

    def test_loopback(self):
        self.assertEqual(web.target_url("http://localhost:8080"),"http://127.0.0.1:8080/")

    def test_snapshot_replacement(self):
        p=self.root/"source.zip"
        with zipfile.ZipFile(p,"w") as z:
            z.writestr("a.txt","data")
        data=p.read_bytes()
        def replace(*args):
            p.write_bytes(b"changed")
            return data
        with patch.object(supply,"read_regular",side_effect=replace):
            r=supply.audit_archive(p,hashlib.sha256(data).hexdigest())
        self.assertEqual(r["files_scanned"],1)

    def test_incomplete_zip(self):
        p=self.root/"a.zip"
        with zipfile.ZipFile(p,"w") as z:
            z.writestr("../file","data")
            z.writestr("a.py","a"*8193)
        r=supply.audit_archive(p)
        self.assertEqual(r["files_skipped"],1)
        self.assertIn("archive.line_limit",r["counts"])

    def test_no_partial_report(self):
        with self.assertRaises(TypeError):
            storage.save({"invalid":object()}, self.root)
        self.assertEqual(list((self.root/"reports").iterdir()),[])

    def test_hardlink(self):
        src=self.root/"src"
        dst=self.root/"dst"
        src.mkdir()
        dst.mkdir()
        (src/"a.py").write_text("data")
        import os
        os.link(src/"a.py",self.root/"other.py")
        with self.assertRaises(ValueError):
            tools.snapshot(src,dst)

    def test_xml_encoding(self):
        p=self.root/"report.xml"
        p.write_bytes("<items/>".encode("utf-16-le"))
        with self.assertRaises(ValueError):
            importers.xml_root(p)
