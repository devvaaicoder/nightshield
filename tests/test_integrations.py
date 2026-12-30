import base64
import contextlib
import io
import hashlib
import json
import os
import pathlib
import tempfile
import unittest
from unittest.mock import patch, Mock
from nightshield import importers,tools,compare
from nightshield.cli import main

class Integrations(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.root=pathlib.Path(self.temp.name)
    def tearDown(self):self.temp.cleanup()
    def file(self,name,data):
        p=self.root/name
        p.write_bytes(data.encode() if isinstance(data,str) else data)
        return p
    def js(self,data):return self.file("report.json",json.dumps(data))
    def test_burp_items_scope_and_redaction(self):
        raw=b"HTTP/1.1 200 OK\r\nSet-Cookie: account=PRIVATE_TOKEN; HttpOnly\r\nX-Content-Type-Options: nosniff\r\n\r\nPRIVATE_BODY"
        encoded=base64.b64encode(raw).decode()
        p=self.file("burp.xml",f'<?xml version="1.0"?><!DOCTYPE items [<!ELEMENT items (item*)>]><items><item><url>https://example.test/a?private=key</url><status>200</status><response base64="true">{encoded}</response></item><item><url>https://other.test/secret</url><status>401</status></item></items>')
        r=importers.import_report("burp-xml",p,"https://example.test/")
        self.assertEqual(r["entries"],2);self.assertEqual(r["processed"],1)
        self.assertTrue(r["scope_verified"]);self.assertEqual(r["responses_with_headers"],1)
        self.assertEqual(r["cookie_totals"]["missing_secure"],1)
        for secret in ("PRIVATE_TOKEN","PRIVATE_BODY","other.test","example.test","private=key"):
            self.assertNotIn(secret,str(r))
    def test_burp_issues(self):
        p=self.file("issues.xml","<issues><issue><severity>High</severity><host>private.test</host></issue></issues>")
        self.assertEqual(importers.import_report("burp-xml",p)["counts"],{"burp.severity.high":1})
        with self.assertRaises(ValueError):importers.import_report("burp-xml",p,"https://private.test")
    def test_xml_entity_reject(self):
        p=self.file("bad.xml",'<!DOCTYPE items [<!ENTITY x SYSTEM "file:///etc/passwd">]><items>&x;</items>')
        with self.assertRaises(ValueError):importers.import_report("burp-xml",p)
    def test_external_dtd_reject(self):
        p=self.file("bad.xml",'<!DOCTYPE nmaprun SYSTEM "https://private.test/dtd"><nmaprun/>')
        with self.assertRaises(ValueError):importers.import_report("nmap-xml",p)
    def test_nmap_summary(self):
        p=self.file("r.xml",'<nmaprun><host><status state="up"/><address addr="private"/><ports><port portid="22"><state state="open"/></port></ports></host></nmaprun>')
        r=importers.import_report("nmap-xml",p);self.assertEqual(r["counts"],{"nmap.host.up":1,"nmap.port.open":1});self.assertNotIn("private",str(r))
    def test_zap_summary(self):
        r=importers.import_report("zap-json",self.js({"site":[{"@name":"private.test","alerts":[{"riskcode":"3","instances":[{"attack":"PRIVATE","uri":"private.test"}]}]}]}))
        self.assertEqual(r["counts"],{"zap.severity.high":1});self.assertNotIn("PRIVATE",str(r))
    def test_nuclei_summary(self):
        p=self.file("result.jsonl",'{"info":{"severity":"medium"},"matched-at":"private.test"}\n{"info":{"severity":"not-a-level"}}\n')
        r=importers.import_report("nuclei-jsonl",p);self.assertEqual(r["counts"],{"nuclei.severity.medium":1,"nuclei.severity.unknown":1});self.assertNotIn("private.test",str(r))
    def test_other_imports(self):
        inputs=[
            ("semgrep-json",{"results":[{"extra":{"severity":"WARNING","lines":"PRIVATE"}}],"errors":[{}]},{"semgrep.severity.warning":1,"semgrep.scan_error":1}),
            ("gitleaks-json",[{"Secret":"PRIVATE","File":"private"}],{"gitleaks.possible_secret":1}),
            ("trivy-json",{"Results":[{"Vulnerabilities":[{"Severity":"CRITICAL","PkgName":"PRIVATE"}],"Secrets":[{"Severity":"HIGH","Match":"PRIVATE"}]}]},{"trivy.vulnerabilities.critical":1,"trivy.secrets.high":1}),
            ("osv-json",{"results":[{"packages":[{"vulnerabilities":[{"id":"PRIVATE"}]}]}]},{"osv.reported_vulnerability":1}),
            ("sarif",{"runs":[{"results":[{"level":"error","message":{"text":"PRIVATE"}}]}]},{"sarif.level.error":1}),
        ]
        for fmt,data,expected in inputs:
            with self.subTest(fmt=fmt):
                r=importers.import_report(fmt,self.js(data));self.assertEqual(r["counts"],expected);self.assertNotIn("PRIVATE",str(r))
    def test_invalid_report_format(self):
        with self.assertRaises(ValueError):importers.import_report("zap-json",self.js({"results":[]}))
    def test_approval_hash_pin_revoke(self):
        p=self.file("tool","fixture");p.chmod(0o700)
        expected=hashlib.sha256(b"fixture").hexdigest()
        with self.assertRaises(ValueError):tools.approve("gitleaks",p,"0"*64,self.root)
        tools.approve("gitleaks",p,expected,self.root)
        self.assertEqual(tools.trusted("gitleaks",self.root),str(p))
        p.write_text("changed")
        with self.assertRaises(ValueError):tools.trusted("gitleaks",self.root)
        tools.revoke("gitleaks",self.root)
        with self.assertRaises(ValueError):tools.trusted("gitleaks",self.root)
    def test_unapproved_or_unauthorized_no_launch(self):
        with patch("nightshield.tools.subprocess.run") as run,patch("nightshield.tools.subprocess.Popen") as popen:
            with self.assertRaises(ValueError):tools.local_scan("gitleaks",self.root,False,self.root)
            with self.assertRaises(ValueError):tools.launch_burp(False,self.root)
            run.assert_not_called();popen.assert_not_called()
    def test_snapshot_exclusions(self):
        p=self.root/"source";p.mkdir();(p/"app.py").write_text("print(1)")
        (p/"node_modules").mkdir();(p/"node_modules"/"pkg.js").write_text("a")
        (p/".gitleaks.toml").write_text("bad")
        (p/"link.py").symlink_to(p/"app.py")
        dest=self.root/"snapshot";dest.mkdir()
        r=tools.snapshot(p,dest)
        self.assertEqual(r["files"],1);self.assertTrue((dest/"app.py").is_file());self.assertFalse((dest/"link.py").exists())
        self.assertFalse((dest/".gitleaks.toml").exists());self.assertFalse((dest/"node_modules").exists())
    def test_fixed_gitleaks_adapter(self):
        p=self.root/"source";p.mkdir();(p/"app.py").write_text("token='synthetic'")
        def fake(argv,**kw):
            self.assertEqual(argv[0],"/trusted/gitleaks");self.assertEqual(argv[1],"dir")
            self.assertIn("--redact=100",argv);self.assertNotIn("API_TOKEN",kw["env"])
            self.assertFalse(kw.get("shell",False))
            pathlib.Path(argv[argv.index("--report-path")+1]).write_text('[{"Secret":"PRIVATE"}]')
            return Mock(returncode=9)
        with patch("nightshield.tools.trusted",return_value="/trusted/gitleaks"),patch("nightshield.tools.no_root"),patch("nightshield.tools.subprocess.run",side_effect=fake),patch.dict(os.environ,{"API_TOKEN":"PRIVATE"}):
            r=tools.local_scan("gitleaks",p,True,self.root)
        self.assertEqual(r["counts"],{"gitleaks.possible_secret":1});self.assertNotIn("PRIVATE",str(r))
    def test_fixed_semgrep_adapter(self):
        p=self.root/"source";p.mkdir();(p/"app.py").write_text("print(1)")
        def fake(argv,**kw):
            self.assertEqual(argv[1],"scan");self.assertIn("--metrics=off",argv)
            self.assertIn("--disable-version-check",argv)
            self.assertTrue(pathlib.Path(argv[argv.index("--config")+1]).is_file())
            pathlib.Path(argv[argv.index("--output")+1]).write_text('{"results":[],"errors":[]}')
            return Mock(returncode=0)
        with patch("nightshield.tools.trusted",return_value="/trusted/semgrep"),patch("nightshield.tools.no_root"),patch("nightshield.tools.subprocess.run",side_effect=fake):
            r=tools.local_scan("semgrep",p,True,self.root)
        self.assertEqual(r["counts"],{})
    def test_burp_launch_no_target(self):
        with patch("nightshield.tools.trusted",return_value="/trusted/burp"),patch("nightshield.tools.no_root"),patch.dict(os.environ,{"DISPLAY":":0"}),patch("nightshield.tools.subprocess.Popen",return_value=Mock(pid=123)) as launch:
            r=tools.launch_burp(True,self.root)
            self.assertTrue(r["launch_requested"])
            self.assertEqual(launch.call_args.args[0],["/trusted/burp"])
    def test_import_only_cannot_execute(self):
        with self.assertRaises(ValueError):tools.local_scan("nuclei",self.root,True,self.root)
    def test_compare_scope_changed(self):
        a=self.file("a.json",json.dumps({"kind":"external","format":"burp-xml","scope_verified":True,"scope_sha256":"a","counts":{}}))
        b=self.file("b.json",json.dumps({"kind":"external","format":"burp-xml","scope_verified":True,"scope_sha256":"b","counts":{}}))
        with self.assertRaises(ValueError):compare.compare(a,b)
    def test_tools_cli(self):
        with patch("nightshield.storage.ROOT",self.root),contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(main(["tools"]),0)
        self.assertIn("offline-report-import",out.getvalue())
if __name__=="__main__":unittest.main()
