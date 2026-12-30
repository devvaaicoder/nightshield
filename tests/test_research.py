import hashlib,json,os,pathlib,tempfile,unittest
from unittest.mock import patch,Mock
from nightshield import importers,research,tools
class ResearchTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.root=pathlib.Path(self.temp.name)
    def tearDown(self):self.temp.cleanup()
    def file(self,name,data):
        p=self.root/name;p.write_bytes(data.encode() if isinstance(data,str) else data);return p
    def test_caido_status(self):
        p=self.file("caido.csv","Status Code,URL,Request\n200,https://private.test,SECRET\n404,https://private.test,SECRET\n")
        r=importers.import_report("caido-csv",p);self.assertEqual(r["counts"],{"caido.http.2xx":1,"caido.http.4xx":1});self.assertNotIn("SECRET",str(r))
    def test_caido_wrong_schema(self):
        with self.assertRaises(ValueError):research.caido_csv(self.file("bad.csv","URL,Other\nx,y"))
    def test_subfinder_scope(self):
        p=self.file("subs.txt","api.example.test\nAPI.EXAMPLE.TEST.\nother.test\nexample.test.evil.test\nnotexample.test\ninvalid\n")
        r=importers.import_report("subfinder-text",p,"https://example.test")
        self.assertEqual(r["counts"],{"subfinder.in_scope_unique":1,"subfinder.out_of_scope":3,"subfinder.invalid":1,"subfinder.duplicate":1})
        self.assertNotIn("example.test",str(r));self.assertTrue(r["scope_verified"])
    def test_subfinder_jsonl(self):
        p=self.file("subs.jsonl",'{"host":"a.example.test","source":"PRIVATE"}\n{"host":"example.test"}\n')
        r=importers.import_report("subfinder-jsonl",p,"https://example.test")
        self.assertEqual(r["processed"],2);self.assertNotIn("PRIVATE",str(r))
    def test_subfinder_scope_required(self):
        with self.assertRaises(ValueError):importers.import_report("subfinder-text",self.file("subs.txt","x.example.test"))
    def test_wireshark(self):
        p=self.file("packets.json",json.dumps([{"_source":{"layers":{"tcp":{"payload":"SECRET"},"ip":{"src":"PRIVATE"},"http":{},"other":{"raw":"PRIVATE"}}}}]))
        r=importers.import_report("wireshark-json",p)
        self.assertEqual(r["counts"],{"wireshark.protocol.ip":1,"wireshark.protocol.tcp":1,"wireshark.protocol.http":1})
        self.assertNotIn("SECRET",str(r));self.assertNotIn("PRIVATE",str(r))
    def test_artifact(self):
        raw=b"\x7fELFsynthetic";r=research.artifact(self.file("blob",raw))
        self.assertEqual(r["format_signature"],"ELF signature");self.assertEqual(r["sha256"],hashlib.sha256(raw).hexdigest())
        self.assertNotIn("synthetic",str(r))
    def test_gui_registry(self):
        for tool in ("caido","ghidra","ida","wireshark"):
            self.assertIn(tool,tools.GUI_TOOLS)
            with patch("nightshield.tools.trusted",return_value="/trusted/"+tool),patch("nightshield.tools.no_root"),patch.dict(os.environ,{"DISPLAY":":0"}),patch("nightshield.tools.subprocess.Popen",return_value=Mock(pid=1)) as launch:
                tools.launch_gui(tool,True,self.root);self.assertEqual(launch.call_args.args[0],["/trusted/"+tool])
    def test_subfinder_not_executed(self):
        with self.assertRaises(ValueError):tools.local_scan("subfinder",self.root,True,self.root)
if __name__=="__main__":unittest.main()
