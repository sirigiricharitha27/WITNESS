"""Run from witness_core/:  python -m unittest discover -s tests -v"""
import json, os, sys, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
sys.path.insert(0, os.path.join(ROOT, "api"))
from app import create_app  # noqa: E402

SHEET = json.load(open(os.path.join(ROOT, "ground_truth", "answer_sheet.json")))
CLEAN = SHEET["quarantined_records"]


class Api(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.c = create_app().test_client()

    def post(self, path, payload):
        return self.c.post(path, json=payload)

    # -- case
    def test_case_endpoint(self):
        r = self.c.get("/api/case").get_json()
        self.assertEqual(len(r["events"]), 67)
        self.assertEqual([x["id"] for x in r["rejected"]], ["vpn:7"])
        self.assertTrue(all(len(h) == 64 for h in r["sha256"].values()))
        self.assertIn("does not prove", r["integrity_note"])
        blob = json.dumps(r)
        for secret in ("true_ms", "true_offset", "generator_truth", "typo_record"):
            self.assertNotIn(secret, blob)             # ground truth must never leak to the client

    def test_integrity_reverification_matches_startup_snapshot(self):
        r = self.c.get("/api/integrity/verify")
        self.assertEqual(r.status_code, 200)
        data = r.get_json()
        self.assertTrue(data["verified"])
        self.assertTrue(all(x["matches"] for x in data["files"].values()))

    def test_scorecard_reproduces_synthetic_answer_sheet(self):
        r = self.c.get("/api/scorecard")
        self.assertEqual(r.status_code, 200)
        data = r.get_json()
        self.assertEqual(data["passed"], data["total"])
        self.assertEqual(data["total"], len(SHEET["claims"]))
        self.assertIn("not a real-world accuracy estimate", data["note"])

    # -- analyze
    def test_analyze_full_reports_conflict_without_fixing_it(self):
        r = self.post("/api/analyze", {}).get_json()
        self.assertFalse(r["feasible"])
        self.assertTrue(r["conflict"]["cycle"])
        self.assertLess(sum(e["weight_ms"] for e in r["conflict"]["cycle"]), 0)
        self.assertEqual(r["quarantined"], [])

    def test_analyze_diagnosis_states(self):
        typo = self.post("/api/analyze", {"quarantine": SHEET["states"]["S1_typo_only_present"]["quarantine"]}).get_json()
        self.assertEqual(typo["conflict"]["single_record_fixes"], ["db:8"])
        step = self.post("/api/analyze", {"quarantine": SHEET["states"]["S2_step_only_present"]["quarantine"]}).get_json()
        self.assertEqual(step["conflict"]["possible_clock_step_between"], [["REQ-110", "REQ-111"]])

    def test_analyze_clean_state(self):
        r = self.post("/api/analyze", {"quarantine": CLEAN}).get_json()
        self.assertTrue(r["feasible"])
        self.assertEqual(r["intervals"]["app"], {"lo": 11450, "hi": 12100})
        self.assertEqual(r["intervals"]["db"], {"lo": 44750, "hi": 45400})
        self.assertEqual(r["intervals"]["edge"], {"lo": None, "hi": -19300})
        self.assertEqual(r["intervals"]["vpn"], {"lo": None, "hi": None})
        self.assertGreater(r["class_counts"]["SETTLED"], 0)
        self.assertGreater(r["class_counts"]["UNDECIDABLE"], 0)

    def test_latency_assumption_changes_results_or_exposes_contradiction(self):
        a = self.post("/api/analyze", {"quarantine": CLEAN, "max_latency_ms": 1000}).get_json()
        b = self.post("/api/analyze", {"quarantine": CLEAN, "max_latency_ms": 60000}).get_json()
        self.assertGreater(a["class_counts"]["SETTLED"], b["class_counts"]["SETTLED"])
        tight = self.post("/api/analyze", {"quarantine": CLEAN, "max_latency_ms": 300}).get_json()
        self.assertFalse(tight["feasible"])

    # -- classify
    def test_every_answer_sheet_claim_through_http(self):
        for c in SHEET["claims"]:
            r = self.post("/api/classify", {"e1": c["e1"], "e2": c["e2"], "quarantine": CLEAN}).get_json()
            self.assertEqual((r["result"], r["order"]), (c["expected_class"], c["expected_order"]), c["label"])

    def test_classify_reports_infeasible_then_feasible_after_clean_quarantine(self):
        claim = SHEET["claims"][0]
        conflict = self.post("/api/classify", {"e1": claim["e1"], "e2": claim["e2"]}).get_json()
        self.assertFalse(conflict["feasible"])
        self.assertEqual(conflict["result"], "INFEASIBLE")
        clean = self.post("/api/classify", {"e1": claim["e1"], "e2": claim["e2"], "quarantine": CLEAN}).get_json()
        self.assertTrue(clean["feasible"])
        self.assertNotEqual(clean["result"], "INFEASIBLE")

    def test_classify_explanation_panel(self):
        c = next(x for x in SHEET["claims"] if "Anchored hop" in x["label"])
        r = self.post("/api/classify", {"e1": c["e1"], "e2": c["e2"], "quarantine": CLEAN}).get_json()
        ex = r["explanation"]
        self.assertEqual(len(ex["records"]), 2)
        for rec in ex["records"]:
            for k in ("raw_time", "utc", "raw", "file", "row"):
                self.assertIn(k, rec)
        self.assertTrue(ex["constraint_chain"])
        self.assertEqual(ex["max_latency_ms"], 1500)
        self.assertIn("feasible", ex["solver_result"])
        self.assertIsNotNone(ex["clock_offset_interval_ms"]["lo"])

    def test_classify_respects_pins(self):
        c = next(x for x in SHEET["claims"] if "Overlapping requests: app handles REQ-103" in x["label"])
        free = self.post("/api/classify", {"e1": c["e1"], "e2": c["e2"], "quarantine": CLEAN}).get_json()
        self.assertEqual(free["result"], "CONTESTED")
        pinned = self.post("/api/classify", {"e1": c["e1"], "e2": c["e2"], "quarantine": CLEAN,
                                             "pins": {"app": 12000}}).get_json()
        self.assertTrue(pinned["feasible"])
        self.assertIn(pinned["result"], ("SETTLED", "CONTESTED", "BOUNDARY"))
        self.assertLessEqual(pinned["true_gap_ms"]["max"] - pinned["true_gap_ms"]["min"],
                             free["true_gap_ms"]["max"] - free["true_gap_ms"]["min"])

    def test_classify_refuses_quarantined_and_unknown_events(self):
        r = self.post("/api/classify", {"e1": "db:8", "e2": "web:1", "quarantine": CLEAN})
        self.assertEqual(r.status_code, 409)
        r = self.post("/api/classify", {"e1": "nope:1", "e2": "web:1"})
        self.assertEqual(r.status_code, 404)

    # -- pin
    def test_pin_joint_propagation(self):
        r = self.post("/api/pin", {"quarantine": CLEAN, "pins": {"app": 11450}}).get_json()
        self.assertTrue(r["feasible"])
        self.assertEqual(r["intervals"]["db"], {"lo": 44750, "hi": 44750})
        self.assertEqual(r["base_intervals"]["db"], {"lo": 44750, "hi": 45400})

    def test_pin_individually_legal_but_jointly_infeasible(self):
        r = self.post("/api/pin", {"quarantine": CLEAN, "pins": {"app": 11450, "db": 45400}}).get_json()
        self.assertFalse(r["feasible"])
        self.assertTrue(r["pins_conflict"])
        self.assertTrue(r["conflict"]["cycle"])

    def test_pin_outside_range_infeasible(self):
        r = self.post("/api/pin", {"quarantine": CLEAN, "pins": {"app": 5000}}).get_json()
        self.assertFalse(r["feasible"])

    # -- validation
    def test_validation(self):
        bad = [("/api/analyze", {"max_latency_ms": -1}), ("/api/analyze", {"max_latency_ms": "fast"}),
               ("/api/analyze", {"max_latency_ms": True}), ("/api/analyze", {"quarantine": "db:8"}),
               ("/api/analyze", {"quarantine": ["zzz:1"]}), ("/api/analyze", {"reference": "mainframe"}),
               ("/api/pin", {"pins": {}}), ("/api/pin", {"pins": {"app": 1.5}}),
               ("/api/pin", {"pins": {"ghost": 5}}), ("/api/pin", {"pins": {"web": 7}}),
               ("/api/pin", {"pins": {"app": 10 ** 12}})]
        for path, payload in bad:
            self.assertEqual(self.post(path, payload).status_code, 400, (path, payload))
        self.assertEqual(self.c.post("/api/analyze", data="not json", content_type="application/json").status_code, 400)
        self.assertEqual(self.post("/api/analyze", [1, 2]).status_code, 400)



    # -- replay & source_meta
    def test_replay_endpoint_returns_eight_live_stages(self):
        r = self.c.get("/api/replay")
        self.assertEqual(r.status_code, 200)
        data = r.get_json()
        self.assertEqual(data["total_steps"], 8)
        self.assertEqual(len(data["stages"]), 8)
        self.assertFalse(data["stages"][4]["feasible"])
        self.assertTrue(data["stages"][6]["feasible"])
        self.assertGreater(data["stages"][7]["class_counts"]["SETTLED"], 0)

    def test_case_includes_source_metadata(self):
        r = self.c.get("/api/case").get_json()
        self.assertIn("source_meta", r)
        self.assertEqual(len(r["source_meta"]), 5)

if __name__ == "__main__":
    unittest.main()
