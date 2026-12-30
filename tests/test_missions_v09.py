import json
import pathlib
import tempfile
import unittest
from unittest.mock import patch
from nightshield import missions, projects, storage, vault, cli

class MissionTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.root=pathlib.Path(self.temp.name)/"private"
        self.file=pathlib.Path(self.temp.name)/"lock.txt"
        self.file.write_text("requests==2.32.0\n",encoding="utf-8")
    def tearDown(self): self.temp.cleanup()
    def spec(self,steps,env="OFF",purpose="custom"):
        return {"project":"clubsnight","environment":env,"purpose":purpose,"steps":steps}
    def run_spec(self,spec,**opts):
        pl=missions.plan(spec,self.root)
        return missions.run(spec,pl["plan_id"],authorized=True,root=self.root,**opts)
    def test_offline_plan_dedup_and_no_network(self):
        step={"kind":"dependency","format":"python","path":str(self.file)}
        spec=self.spec([step,step,{"kind":"sql-check","suite":"clubsnight"},{"kind":"session-checklist"}])
        pl=missions.plan(spec,self.root)
        self.assertEqual(len(pl["steps"]),3)
        self.assertEqual(pl["request_budget"],0)
        with patch("nightshield.web.audit",side_effect=AssertionError("network")) as net:
            out=self.run_spec(spec)
        net.assert_not_called()
        self.assertEqual(out["status"],"complete")
        self.assertEqual(out["completed"],3)
        saved=vault.Vault(self.root,"clubsnight","OFF",out["mission_id"],resume=True)
        self.assertEqual(saved.recorded_steps(),("step-01","step-02","step-03"))
        self.assertTrue(saved.export("csv").is_file())
        self.assertEqual(len(saved.export("jsonl").read_text().splitlines()),3)
        self.assertIn("aggregate evidence",saved.export("html").read_text())
        sarif=json.loads(saved.export("sarif").read_text())
        self.assertEqual(sarif["runs"][0]["results"],[])
        self.assertTrue(sarif["runs"][0]["properties"]["aggregateOnly"])
    def test_authorization_and_scope_drift(self):
        spec=self.spec([{"kind":"head"}],"PROD")
        projects.set_environment("clubsnight","PROD","https://example.com",root=self.root)
        pl=missions.plan(spec,self.root)
        with patch("nightshield.web.audit") as net:
            with self.assertRaises(ValueError):missions.run(spec,pl["plan_id"],root=self.root,confirmed_target=pl["target"])
            with self.assertRaises(ValueError):missions.run(spec,"wrong",authorized=True,root=self.root,confirmed_target=pl["target"])
            with self.assertRaises(ValueError):missions.run(spec,pl["plan_id"],authorized=True,root=self.root,confirmed_target="https://example.org/")
            projects.set_environment("clubsnight","PROD","https://example.org",root=self.root)
            with self.assertRaises(ValueError):missions.run(spec,pl["plan_id"],authorized=True,root=self.root,confirmed_target=pl["target"])
        net.assert_not_called()
    def test_no_head_in_offline_environment_or_arbitrary_task(self):
        for spec in (self.spec([{"kind":"head"}]),self.spec([{"kind":"shell","path":"x"}]),self.spec([{"kind":"sql-check","suite":"demo","args":"bad"}])):
            with self.assertRaises(ValueError):missions.plan(spec,self.root)
    def test_project_and_source_environment_isolation(self):
        for spec in (self.spec([{"kind":"sql-check","suite":"swink"}]),self.spec([{"kind":"sql-check","suite":"all"}]),self.spec([{"kind":"har","path":str(self.file)}],"SRC")):
            with self.assertRaises(ValueError):missions.plan(spec,self.root)
    def test_head_one_request_and_stop_on_health_error(self):
        projects.set_environment("clubsnight","PROD","https://example.com",root=self.root)
        spec=self.spec([{"kind":"head"},{"kind":"head"},{"kind":"sql-check","suite":"clubsnight"}],"PROD")
        pl=missions.plan(spec,self.root)
        self.assertEqual(pl["request_budget"],1)
        with patch("nightshield.web.audit",return_value={"kind":"web","status":429,"requests":1}) as net:
            out=self.run_spec(spec,confirmed_target=pl["target"])
        net.assert_called_once_with(pl["target"])
        self.assertEqual(out["status"],"partial")
        self.assertEqual(out["completed"],1)
        with self.assertRaises(ValueError):self.run_spec(spec,confirmed_target=pl["target"],mission_id=out["mission_id"])
    def test_emergency_stop_and_offline_resume(self):
        spec=self.spec([{"kind":"session-checklist"},{"kind":"sql-check","suite":"demo"}])
        real=missions._run_step
        def interrupted(step,target):
            if step["kind"]=="sql-check":raise KeyboardInterrupt()
            return real(step,target)
        with patch("nightshield.missions._run_step",side_effect=interrupted):
            stopped=self.run_spec(spec)
        self.assertEqual(stopped["status"],"stopped")
        self.assertEqual(stopped["completed"],1)
        with patch("nightshield.missions._run_step",wraps=real) as engine:
            resumed=self.run_spec(spec,mission_id=stopped["mission_id"])
        self.assertEqual(engine.call_count,1)
        self.assertEqual(resumed["status"],"complete")
        self.assertEqual(resumed["completed"],2)
    def test_resume_recovers_durable_record_after_checkpoint(self):
        spec=self.spec([{"kind":"session-checklist"},{"kind":"sql-check","suite":"demo"}])
        pl=missions.plan(spec,self.root)
        v=vault.Vault(self.root,"clubsnight","OFF")
        v.checkpoint("running",[],2,plan_id=pl["plan_id"])
        v.record("step-01",{"kind":"session-checklist"})
        # Crash between record and checkpoint; next run skips durable evidence.
        with patch("nightshield.missions._run_step",wraps=missions._run_step) as engine:
            out=self.run_spec(spec,mission_id=v.mission_id)
        self.assertEqual(out["status"],"complete");self.assertEqual(engine.call_count,1)
    def test_mismatch_fails_and_no_sensitive_paths_in_summary(self):
        bad=pathlib.Path(self.temp.name)/"private-token-example.txt"
        spec=self.spec([{"kind":"dependency","format":"python","path":str(bad)}])
        with patch("nightshield.web.audit",side_effect=AssertionError("network")):
            out=self.run_spec(spec)
        self.assertEqual(out["status"],"failed")
        for f in pathlib.Path(out["vault"]).rglob("*.json"):
            self.assertNotIn("private-token-example",f.read_text())
    def test_compare_requires_completed_same_scope_and_not_claim_fixed(self):
        spec=self.spec([{"kind":"session-checklist"}])
        a=self.run_spec(spec);b=self.run_spec(spec)
        out=missions.compare_missions("clubsnight","OFF",a["mission_id"],b["mission_id"],root=self.root)
        self.assertEqual(out["validation"],"NOT_CONFIRMED")
        self.assertTrue(all(n==0 for n in out["delta"].values()))
        with self.assertRaises(ValueError):missions.compare_missions("swink","OFF",a["mission_id"],b["mission_id"],root=self.root)
    def test_sql_source_root_invalid_or_mismatched(self):
        bad=self.spec([{"kind":"sql-check","suite":"demo","source_root":str(self.root)}])
        with self.assertRaises(ValueError):missions.plan(bad,self.root)
        spec=self.spec([{"kind":"sql-check","suite":"clubsnight","source_root":str(self.root/"missing")}])
        self.assertEqual(self.run_spec(spec)["status"],"failed")
    def test_php_mission_saves_only_aggregate(self):
        root=pathlib.Path(self.temp.name)/"laravel"
        (root/"config").mkdir(parents=True)
        (root/"config"/"app.php").write_text("<?php return ['debug' => true]; // SECRET-DUMMY")
        rep=pathlib.Path(self.temp.name)/"composer-audit.json"
        rep.write_text(json.dumps({"advisories":{"masked/package":[{"severity":"high","title":"SECRET-DUMMY"}]},"abandoned":{}}))
        spec=self.spec([{"kind":"php-audit","path":str(root)},{"kind":"composer-audit","path":str(rep)}],"SRC","source")
        with patch("nightshield.web.audit",side_effect=AssertionError("no network")) as net:
            out=self.run_spec(spec)
        net.assert_not_called()
        self.assertEqual(out["status"],"complete")
        self.assertEqual(out["severity"]["S3"],1)
        v=vault.Vault(self.root,"clubsnight","SRC",out["mission_id"],resume=True)
        self.assertEqual(len(v.recorded_steps()),2)
        for f in v.evidence.glob("*.json"):
            data=f.read_text()
            self.assertNotIn("SECRET-DUMMY",data);self.assertNotIn("masked/package",data)
        self.assertIn("php.debug_enabled_default_review",(v.evidence/"step-01.json").read_text())
    def test_cli_end_to_end(self):
        spec=self.spec([{"kind":"sql-check","suite":"demo"}])
        plan_file=pathlib.Path(self.temp.name)/"mission.json"
        plan_file.write_text(json.dumps(spec))
        with patch.object(storage,"ROOT",self.root),patch("builtins.print"):
            self.assertEqual(cli.main(["mission-plan",str(plan_file)]),0)
            pl=missions.plan(spec,self.root)
            self.assertEqual(cli.main(["mission-run",str(plan_file),"--plan-id",pl["plan_id"],"--authorized"]),0)
            self.assertEqual(cli.main(["project-list"]),0)

if __name__=="__main__":unittest.main()

