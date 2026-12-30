import tempfile
import unittest
from pathlib import Path
from nightshield import vault, statement

class StatementTests(unittest.TestCase):
    def test_letter_is_evidence_based_not_attribution_or_raw_data(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)/"private"
            v=vault.Vault(root,"clubsnight","OFF")
            v.checkpoint("running",[],1,plan_id="a"*64)
            v.record("step-01",{"kind":"sql-check","checks":5,"failed":1,"token":"SECRET-QA-TOKEN"})
            v.checkpoint("partial",["step-01"],1,plan_id="a"*64)
            path,text=statement.create(v,"authorization","123abcd","456abcd")
            self.assertEqual(path.read_text(),text)
            self.assertIn("REGRESSION FAILED (fixture lokal)",text)
            self.assertIn("SHA-256:",text)
            self.assertNotIn("SECRET-QA-TOKEN",text)
            self.assertIn("bukan bukti bahwa pihak tertentu",text)
            self.assertEqual(path.stat().st_mode & 0o777,0o600)
            with self.assertRaises(ValueError):statement.create(v,affected_commit="raw-token")
    def test_baseline_same_scope_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)/"private"
            def mission(project):
                v=vault.Vault(root,project,"OFF")
                v.checkpoint("running",[],1,plan_id="b"*64)
                v.record("step-01",{"kind":"web","findings":[]})
                v.checkpoint("complete",["step-01"],1,plan_id="b"*64)
                return v
            a=mission("clubsnight");b=mission("clubsnight");c=mission("swink")
            self.assertIn("Perbandingan baseline",statement.create(b,baseline=a.mission_id)[1])
            with self.assertRaises(ValueError):statement.create(b,baseline=c.mission_id)

if __name__=="__main__":unittest.main()
