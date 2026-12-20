"""Run:  python -m unittest discover -s tests -v   (from witness_core/)"""
import json, os, sys, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
sys.path.insert(0, os.path.join(ROOT, "engine"))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import witness_engine as W            # noqa: E402
import build_answer_sheet as LP       # noqa: E402

INF = float("inf")
CASE = W.load_case(os.path.join(ROOT, "data"))
TRUTH = json.load(open(os.path.join(ROOT, "ground_truth", "generator_truth.json")))
SHEET = json.load(open(os.path.join(ROOT, "ground_truth", "answer_sheet.json")))
BY_ID = {e["id"]: e for e in CASE["events"]}
PL = TRUTH["planted"]
CLEAN_Q = frozenset(SHEET["quarantined_records"])


def settled_pairs(res):
    s = set()
    for i in res["active"]:
        for j in res["active"]:
            if i["id"] < j["id"]:
                c = W.classify(res["solution"], i, j)
                if c["cls"] == "SETTLED":
                    s.add((i["id"], j["id"], c["order"]))
    return s


class Normalization(unittest.TestCase):
    def test_all_timestamps_match_generator_observed_times(self):
        for e in CASE["events"]:
            self.assertEqual(e["t"], TRUTH["events"][e["id"]]["observed_ms"], e["id"])

    def test_original_timestamp_and_record_preserved(self):
        e = BY_ID["db:1"]
        self.assertRegex(e["raw_time"], r"^\d\d-\d\d-\d{4} ")
        self.assertIn("table_name", e["raw"])

    def test_malformed_record_rejected_not_guessed(self):
        self.assertEqual([r["id"] for r in CASE["rejected"]], [PL["malformed_record"]])
        self.assertIn("missing", CASE["rejected"][0]["reason"])

    def test_naive_and_undeclared_local_times_refused(self):
        with self.assertRaises(W.TimeParseError):
            W.parse_time("2026-12-05T09:00:00", {"time_format": "iso8601"})
        with self.assertRaises(W.TimeParseError):
            W.parse_time("05-12-2026 09:00:00.000", {"time_format": "%d-%m-%Y %H:%M:%S.%f"})
        with self.assertRaises(W.TimeParseError):
            W.parse_time("not-a-time", {"time_format": "epoch_millis"})


class Feasibility(unittest.TestCase):
    def state(self, q):
        a = W.analyse(CASE, quarantine=frozenset(q))
        return a, W.diagnose(CASE["sources"], a["anchors"], a["L"], frozenset(q))

    def test_all_four_states_match_sheet(self):
        for name, st in SHEET["states"].items():
            a, d = self.state(st["quarantine"])
            self.assertEqual(a["solution"]["feasible"], st["expected"] == "FEASIBLE", name)
            if "single_record_fixes" in st:
                self.assertEqual(d["single_record_fixes"], st["single_record_fixes"], name)
            if "possible_clock_step_between" in st:
                self.assertEqual([list(x) for x in d["possible_clock_step_between"]],
                                 st["possible_clock_step_between"], name)

    def test_conflict_cycle_is_reported_with_records(self):
        a, d = self.state([])
        self.assertTrue(d["cycle"])
        self.assertTrue(all(e["records"] for e in d["cycle"]))
        self.assertGreater(sum(e["w"] for e in d["cycle"]), -10 ** 9)
        self.assertLess(sum(e["w"] for e in d["cycle"]), 0)        # a genuine negative cycle

    def test_true_offsets_lie_inside_feasible_intervals(self):
        a = W.analyse(CASE, quarantine=CLEAN_Q)
        iv = W.offset_intervals(a["solution"], "web")
        for s, (lo, hi) in iv.items():
            self.assertLessEqual(lo, TRUTH["true_offset_ms"][s], s)
            self.assertLessEqual(TRUTH["true_offset_ms"][s], hi, s)

    def test_intervals_match_independent_lp(self):
        rows = LP.lp_anchor_rows(TRUTH, CASE["rules"], 1500, set(CLEAN_Q))
        a = W.analyse(CASE, quarantine=CLEAN_Q)
        for s in ("app", "db", "edge", "vpn"):
            lo, hi = W.offset_bounds(a["solution"], "web", s)
            plo, phi = LP.lp_bounds(rows, "web", s)
            self.assertEqual((lo, hi), (plo, phi), s)


class Classification(unittest.TestCase):
    def setUp(self):
        self.a = W.analyse(CASE, quarantine=CLEAN_Q)

    def test_every_sheet_claim_reproduced(self):
        for c in SHEET["claims"]:
            r = W.classify(self.a["solution"], BY_ID[c["e1"]], BY_ID[c["e2"]])
            self.assertEqual((r["cls"], r["order"]), (c["expected_class"], c["expected_order"]), c["label"])

    def test_all_pairs_agree_with_independent_lp(self):
        rows = LP.lp_anchor_rows(TRUTH, CASE["rules"], 1500, set(CLEAN_Q))
        ev = TRUTH["events"]
        n = 0
        for i in self.a["active"]:
            for j in self.a["active"]:
                if i["id"] < j["id"]:
                    r = W.classify(self.a["solution"], i, j)
                    self.assertEqual((r["cls"], r["order"]), LP.lp_classify(rows, ev[i["id"]], ev[j["id"]]), (i["id"], j["id"]))
                    n += 1
        self.assertGreater(n, 1500)

    def test_soundness_settled_and_boundary_never_contradict_true_order(self):
        for i in self.a["active"]:
            for j in self.a["active"]:
                if i["id"] >= j["id"]:
                    continue
                r = W.classify(self.a["solution"], i, j)
                ti, tj = TRUTH["events"][i["id"]]["true_ms"], TRUTH["events"][j["id"]]["true_ms"]
                if r["cls"] == "SETTLED":
                    self.assertTrue((ti < tj) if r["order"] == "e1<e2" else (tj < ti), (i["id"], j["id"]))
                if r["cls"] == "BOUNDARY":
                    self.assertTrue((ti <= tj) if r["order"] == "e1<=e2" else (tj <= ti), (i["id"], j["id"]))

    def test_every_class_is_exercised(self):
        seen = set()
        for i in self.a["active"]:
            for j in self.a["active"]:
                if i["id"] < j["id"]:
                    seen.add(W.classify(self.a["solution"], i, j)["cls"])
        self.assertTrue({"SETTLED", "CONTESTED", "BOUNDARY", "UNDECIDABLE"} <= seen, seen)

    def test_explanation_panel_has_evidence(self):
        c = next(x for x in SHEET["claims"] if "Anchored hop" in x["label"])
        r = W.classify(self.a["solution"], BY_ID[c["e1"]], BY_ID[c["e2"]])
        self.assertTrue(r["why"])
        self.assertIn("offset_interval", r)


class LatencyAssumption(unittest.TestCase):
    def test_wider_assumption_never_creates_settled_claims(self):
        sets = {}
        for L in (1000, 1500, 5000, 60000):
            a = W.analyse(CASE, max_latency_ms=L, quarantine=CLEAN_Q)
            self.assertTrue(a["solution"]["feasible"], L)
            sets[L] = settled_pairs(a)
        self.assertTrue(sets[1500] <= sets[1000])
        self.assertTrue(sets[5000] <= sets[1500])
        self.assertTrue(sets[60000] <= sets[5000])
        self.assertLess(len(sets[60000]), len(sets[1000]))      # the slider changes real conclusions

    def test_too_tight_assumption_exposes_contradiction_not_silence(self):
        a = W.analyse(CASE, max_latency_ms=300, quarantine=CLEAN_Q)
        self.assertFalse(a["solution"]["feasible"])


class JointSliders(unittest.TestCase):
    def setUp(self):
        self.a = W.analyse(CASE, quarantine=CLEAN_Q)
        self.src, self.edges = CASE["sources"], self.a["edges"]

    def test_value_inside_individual_range_can_still_be_jointly_infeasible(self):
        iv = W.offset_intervals(self.a["solution"], "web")
        app_lo, app_hi = iv["app"]
        db_lo, db_hi = iv["db"]
        # pinning app at its LOWER end collapses db's feasible range (joint propagation)
        sol = W.fix_offsets(self.src, self.edges, {"app": app_lo}, "web")
        self.assertTrue(sol["feasible"])
        db2 = W.offset_intervals(sol, "web")["db"]
        self.assertEqual(db2, (db_lo, db_lo))
        self.assertNotEqual(db2, (db_lo, db_hi))
        # app=low and db=high are each inside their own interval, yet jointly impossible
        self.assertTrue(app_lo <= app_lo <= app_hi and db_lo <= db_hi <= db_hi)
        bad = W.fix_offsets(self.src, self.edges, {"app": app_lo, "db": db_hi}, "web")
        self.assertFalse(bad["feasible"])

    def test_value_outside_range_rejected(self):
        self.assertFalse(W.fix_offsets(self.src, self.edges, {"app": 5000}, "web")["feasible"])

    def test_pinning_true_offsets_stays_feasible(self):
        t = TRUTH["true_offset_ms"]
        self.assertTrue(W.fix_offsets(self.src, self.edges, {"app": t["app"], "db": t["db"]}, "web")["feasible"])


class NeverSilent(unittest.TestCase):
    def test_quarantine_is_explicit_and_reversible(self):
        full = W.analyse(CASE)
        self.assertEqual(len(full["active"]), len(CASE["events"]))
        q = W.analyse(CASE, quarantine=CLEAN_Q)
        self.assertEqual(len(q["active"]), len(CASE["events"]) - len(CLEAN_Q))
        self.assertEqual(BY_ID[PL["typo_record"]]["t"], TRUTH["events"][PL["typo_record"]]["observed_ms"])  # timestamp untouched


if __name__ == "__main__":
    unittest.main()
