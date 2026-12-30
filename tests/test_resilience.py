import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from nightshield import resilience,missions,projects,vault

BASE={"requests":100,"duration_seconds":60,"status_429":0,"status_5xx":0,"p95_ms":200,"health_ok":True,"waf_blocked":0}

class ResilienceTests(unittest.TestCase):
    def test_stops_early_and_waf_is_observation(self):
        self.assertEqual(resilience.assess(BASE)["status"],"OBSERVE")
        for changes in ({"health_ok":False},{"status_429":1},{"status_5xx":1},{"p95_ms":1000}):
            self.assertEqual(resilience.assess(dict(BASE,**changes))["status"],"STOP_RECOMMENDED")
        obs=resilience.assess(dict(BASE,waf_blocked=3))
        self.assertEqual(obs["status"],"OBSERVE")
        self.assertEqual(obs["counts"]["resilience.waf_blocked_observation"],3)
        self.assertFalse(obs["scope_verified"])
    def test_invalid_counts_and_arbitrary_fields(self):
        for changes in ({"status_5xx":101},{"health_ok":"true"},{"payload":"raw"},{"p95_ms":float("nan")},{"requests":True}):
            with self.assertRaises(ValueError):resilience.assess(dict(BASE,**changes))
    def test_guard_prioritizes_health_and_prevents_network_before_stop(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)/"local"
            p=Path(tmp)/"health.json";p.write_text(json.dumps(dict(BASE,status_429=2)))
            projects.set_environment("clubsnight","PROD","https://example.com/",root=root)
            spec={"project":"clubsnight","environment":"PROD","purpose":"infrastructure","steps":[{"kind":"head"},{"kind":"resilience-review","path":str(p)}]}
            pl=missions.plan(spec,root)
            self.assertEqual(pl["steps"][0]["kind"],"resilience-review")
            with patch("nightshield.web.audit",side_effect=AssertionError("No further network")) as net:
                result=missions.run(spec,pl["plan_id"],True,confirmed_target=pl["target"],root=root)
            net.assert_not_called()
            self.assertEqual(result["status"],"partial")
            self.assertEqual(result["completed"],1)
            v=vault.Vault(root,"clubsnight","PROD",result["mission_id"],resume=True)
            s=(v.evidence/"step-01.json").read_text()
            self.assertIn("STOP_RECOMMENDED",s);self.assertIn("requests_observed",s)
    def test_offline_stop_requires_fresh_plan_not_resume(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)/"local";p=Path(tmp)/"health.json";p.write_text(json.dumps(dict(BASE,health_ok=False)))
            spec={"project":"clubsnight","environment":"OFF","purpose":"custom","steps":[{"kind":"resilience-review","path":str(p)},{"kind":"session-checklist"}]}
            pl=missions.plan(spec,root)
            o=missions.run(spec,pl["plan_id"],True,root=root)
            self.assertEqual(o["status"],"partial")
            with self.assertRaises(ValueError):missions.run(spec,pl["plan_id"],True,root=root,mission_id=o["mission_id"])

if __name__=="__main__":unittest.main()
