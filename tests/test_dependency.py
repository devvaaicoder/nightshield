import json,os,pathlib,tempfile,unittest
from unittest.mock import patch,Mock
from nightshield import dependency, storage, har, compare, tools, importers
class DependencyTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.root=pathlib.Path(self.temp.name)
    def tearDown(self):self.temp.cleanup()
    def file(self,name,data):
        p=self.root/name;p.write_text(data);return p
    def js(self,name,data):return self.file(name,json.dumps(data))
    def test_npm_components_and_metadata(self):
        p=self.js("package-lock.json",{"packages":{"":{},"node_modules/a":{"version":"1.2.3","integrity":"sha512-x","resolved":"https://registry.npmjs.org/a"},"node_modules/@b/c":{"version":"2.0.0","hasInstallScript":True,"resolved":"https://private.registry/path?token=PRIVATE"},"node_modules/a/node_modules/a":{"version":"1.2.3"},"node_modules/local":{"version":"file:../app"}}})
        r=dependency.inventory(p,"npm")
        self.assertEqual(r["total_components"],2)
        self.assertEqual(r["counts"]["dependency.install_hook_review"],1)
        self.assertEqual(r["counts"]["dependency.alternate_registry_review"],1)
        self.assertEqual(r["counts"]["dependency.unpinned_review"],1)
        self.assertNotIn("PRIVATE",str(r));self.assertNotIn("private.registry",str(r))
    def test_go_inventory(self):
        p=self.file("go.mod","module example.test/foo\nrequire (\n example.test/a v1.2.3 // indirect\n)\nrequire example.test/b v2.0.0\nreplace example.test/c => ../local\n")
        r=dependency.inventory(p,"go");self.assertEqual(r["total_components"],2);self.assertEqual(r["counts"]["dependency.go_replace_review"],1)
    def test_python_inventory(self):
        p=self.file("requirements.txt","Foo_Bar==1.2.3\nfoo-bar==1.2.3\nrequests>=2.0\nmy-lib @ https://private.test/SECRET\nother==1.*\n")
        r=dependency.inventory(p,"python")
        self.assertEqual(r["components"],[{"name":"foo-bar","version":"1.2.3"}])
        self.assertEqual(r["counts"]["dependency.unpinned_review"],3);self.assertNotIn("SECRET",str(r))
    def test_npm_invalid_format(self):
        with self.assertRaises(ValueError):dependency.inventory(self.js("bad.json",{"dependencies":{}}),"npm")
    def test_drift(self):
        a={"kind":"dependency","format":"npm","profile":"custom","components":[{"name":"a","version":"1.0.0"},{"name":"b","version":"2.0.0"}]}
        b=dict(a,components=[{"name":"a","version":"1.1.0"},{"name":"c","version":"1.0.0"}])
        r=dependency.drift(a,b)
        self.assertEqual((r["version_changed_packages"],r["added_packages"],r["removed_packages"]),(1,1,1))
        with self.assertRaises(ValueError):dependency.drift(a,dict(b,profile="other"))
    def test_symlink_read_refused(self):
        p=self.file("real.json","{}");link=self.root/"link.json";link.symlink_to(p)
        for fn in (storage.load_json,importers.read_bytes):
            with self.assertRaises(ValueError):fn(link)
    @unittest.skipUnless(hasattr(os,"mkfifo"),"POSIX FIFO")
    def test_fifo_read_refused(self):
        p=self.root/"fifo";os.mkfifo(p)
        with self.assertRaises(ValueError):storage.read_regular(p,100)
    def test_file_size_limit(self):
        p=self.file("large.txt","abcdef")
        with self.assertRaises(ValueError):storage.read_regular(p,5)
    def test_scope_har(self):
        rows=[{"request":{"url":"https://one.test/path?secret=x"},"response":{"status":200,"headers":[]}},
              {"request":{"url":"https://other.test/"},"response":{"status":401,"headers":[]}}]
        r=har.audit_har(self.js("capture.har",{"log":{"entries":rows}}),"https://one.test/")
        self.assertEqual(r["processed"],1);self.assertEqual(r["out_of_scope"],1)
        self.assertTrue(r["scope_verified"]);self.assertNotIn("one.test",str(r))
        a=self.js("a.json",r);b=self.js("b.json",dict(r,scope_sha256="OTHER"))
        with self.assertRaises(ValueError):compare.compare(a,b)
    def test_gui_env_filter(self):
        with patch("nightshield.tools.trusted",return_value="/trusted/caido"),patch("nightshield.tools.no_root"),patch.dict(os.environ,{"DISPLAY":":0","EXAMPLE_API_KEY":"SECRET"}),patch("nightshield.tools.subprocess.Popen",return_value=Mock(pid=1)) as launch:
            tools.launch_gui("caido",True,self.root)
            self.assertNotIn("EXAMPLE_API_KEY",launch.call_args.kwargs["env"])
            self.assertEqual(launch.call_args.kwargs["env"]["DISPLAY"],":0")
if __name__=="__main__":unittest.main()
