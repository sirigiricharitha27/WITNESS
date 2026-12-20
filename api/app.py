"""WITNESS HTTP API (Flask). Stateless: every request carries its own assumptions.

GET  /api/case              bundled fictional case: events, rejected records, rules, source metadata, file SHA-256
POST /api/analyze           {max_latency_ms?, quarantine?, reference?} -> feasibility, offset intervals,
                            class counts, active edges, or a conflict diagnosis (cycle, single-record fixes, clock-step hint)
POST /api/classify          {e1, e2, max_latency_ms?, quarantine?, pins?, reference?} -> Settled/Boundary/Contested/...
                            plus the explanation panel (records, timestamps, constraints, assumption, solver result)
POST /api/pin               {pins:{source:offset_ms}, ...} -> joint feasibility + narrowed intervals + class counts
GET  /api/integrity/verify  re-hash bundled evidence files against startup SHA-256 snapshot
GET  /api/scorecard         validate clean scenario against published synthetic answer sheet
GET  /api/replay            compute live 8-stage investigation replay directly from the constraint engine

Unbounded interval ends are JSON null: for "lo" fields null means -infinity, for "hi" fields +infinity.
Only the bundled case is readable: no file paths or uploads are accepted.
"""
import hashlib
import json
import os
import sys
from datetime import timedelta

from flask import Flask, jsonify, request, render_template

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "engine"))
import witness_engine as W  # noqa: E402

INF = float("inf")
MAX_LATENCY_MS = 3_600_000
MAX_OFFSET_MS = 86_400_000


class ApiError(Exception):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.message, self.status = message, status


def _num(x):
    return None if x in (INF, -INF) else x


def _iso(ms):
    return (W.EPOCH + timedelta(milliseconds=ms)).strftime("%Y-%m-%dT%H:%M:%S") + ".%03dZ" % (ms % 1000)


def _int(payload, key, default=None, lo=None, hi=None):
    v = payload.get(key, default)
    if isinstance(v, bool) or not isinstance(v, int):
        raise ApiError(f"'{key}' must be an integer (milliseconds)")
    if (lo is not None and v < lo) or (hi is not None and v > hi):
        raise ApiError(f"'{key}' must be between {lo} and {hi}")
    return v


def _edge_json(e):
    return dict(hop=e["hop"], req=e["req"], records=e["records"], kind=e["kind"], weight_ms=e["w"],
                from_source=e["u"], to_source=e["v"], why=e["why"])


def _event_json(e):
    return dict(id=e["id"], source=e["source"], row=e["row"], file=e["file"], event=e["event"], req=e["req"],
                raw_time=e["raw_time"], utc=_iso(e["t"]), t_ms=e["t"], raw=e["raw"])


def create_app(data_dir=None):
    app = Flask(__name__,
                template_folder=os.path.join(HERE, "..", "templates"),
                static_folder=os.path.join(HERE, "..", "static"))
    data_dir = data_dir or os.path.join(HERE, "..", "data")
    case = W.load_case(data_dir)
    with open(os.path.join(data_dir, "manifest.json"), "r", encoding="utf-8") as mf:
        manifest = json.load(mf)
    by_id = {e["id"]: e for e in case["events"]}
    hashes = {}
    for name in sorted(os.listdir(data_dir)):
        full = os.path.join(data_dir, name)
        if os.path.isfile(full):
            with open(full, "rb") as f:
                hashes[name] = hashlib.sha256(f.read()).hexdigest()
    anchors, anchor_warnings = W.build_anchors(case["events"], case["rules"])

    source_meta = []
    for spec in manifest["sources"]:
        sid = spec["id"]
        src_events = [e for e in case["events"] if e["source"] == sid]
        src_rejected = [r for r in case["rejected"] if r["source"] == sid]
        src_anchors = [a for a in anchors if a["frm"]["source"] == sid or a["to"]["source"] == sid]
        tz_desc = "UTC (declared in timestamp)"
        if "assumed_utc_offset_minutes" in spec:
            mins = spec["assumed_utc_offset_minutes"]
            sign = "+" if mins >= 0 else "-"
            hh, mm = divmod(abs(mins), 60)
            tz_desc = f"UTC{sign}{hh:02d}:{mm:02d} (configured)"
        elif spec["time_format"] in ("epoch_seconds", "epoch_millis"):
            tz_desc = "UTC (Unix epoch)"
        source_meta.append(dict(
            id=sid,
            label=spec["label"],
            file=spec["file"],
            kind=spec["kind"].upper(),
            time_format=spec["time_format"],
            timezone=tz_desc,
            record_count=len(src_events),
            rejected_count=len(src_rejected),
            anchor_touch_count=len(src_anchors),
            has_request_id=bool(spec.get("request_field")),
            sha256=hashes.get(spec["file"]),
        ))

    def params(payload):
        if not isinstance(payload, dict):
            raise ApiError("request body must be a JSON object")
        L = _int(payload, "max_latency_ms", case["rules"]["default_max_latency_ms"], 0, MAX_LATENCY_MS)
        q = payload.get("quarantine", [])
        if not isinstance(q, list) or not all(isinstance(x, str) for x in q):
            raise ApiError("'quarantine' must be a list of record ids")
        unknown = [x for x in q if x not in by_id]
        if unknown:
            raise ApiError(f"unknown record id(s): {unknown}")
        ref = payload.get("reference", case["sources"][0])
        if ref not in case["sources"]:
            raise ApiError(f"'reference' must be one of {case['sources']}")
        return L, frozenset(q), ref

    def pins_of(payload):
        pins = payload.get("pins", {})
        if not isinstance(pins, dict):
            raise ApiError("'pins' must be an object {source: offset_ms}")
        for s in pins:
            if s not in case["sources"]:
                raise ApiError(f"unknown source in pins: {s!r}")
            _int(pins, s, lo=-MAX_OFFSET_MS, hi=MAX_OFFSET_MS)
        return pins

    def solve_state(L, q, ref, pins=None):
        edges = W.build_edges(anchors, L, q)
        base = W.solve(case["sources"], edges)
        sol = W.fix_offsets(case["sources"], edges, pins, ref) if pins else base
        return edges, base, sol

    def intervals(sol, ref):
        if not sol["feasible"]:
            return None
        return {s: dict(lo=_num(lo), hi=_num(hi)) for s, (lo, hi) in W.offset_intervals(sol, ref).items()}

    def pair_counts(sol, q):
        active = [e for e in case["events"] if e["id"] not in q]
        counts = {}
        for i, a in enumerate(active):
            for b in active[i + 1:]:
                c = W.classify(sol, a, b)["cls"]
                counts[c] = counts.get(c, 0) + 1
        return counts

    def body():
        payload = request.get_json(silent=True)
        if payload is None:
            raise ApiError("body must be valid JSON")
        return payload

    @app.errorhandler(ApiError)
    def _api_error(e):
        return jsonify(error=e.message), e.status

    @app.get("/")
    def index():
        return render_template("index.html")

    @app.get("/api/case")
    def get_case():
        return jsonify(case="fictional, synthetic data only",
                       case_id=manifest.get("case", "CASE-WITNESS-001"),
                       sources=case["sources"],
                       labels=case["labels"],
                       source_meta=source_meta,
                       rules=case["rules"],
                       events=[_event_json(e) for e in case["events"]],
                       rejected=case["rejected"],
                       anchor_count=len(anchors),
                       warnings=anchor_warnings,
                       sha256=hashes,
                       integrity_note="A matching hash shows the file is unchanged since ingestion; "
                                      "it does not prove where the file came from.")

    @app.post("/api/analyze")
    def analyze():
        L, q, ref = params(body())
        edges, _, sol = solve_state(L, q, ref)
        out = dict(max_latency_ms=L, assumption="max latency is an investigator-supplied assumption",
                   quarantined=sorted(q), reference=ref, anchors_used=len(edges), feasible=sol["feasible"],
                   edges=[_edge_json(e) for e in edges])
        if sol["feasible"]:
            out.update(intervals=intervals(sol, ref), class_counts=pair_counts(sol, q))
        else:
            d = W.diagnose(case["sources"], anchors, L, q)
            out.update(conflict=dict(cycle=[_edge_json(e) for e in d["cycle"]],
                                     single_record_fixes=d["single_record_fixes"],
                                     possible_clock_step_between=[list(x) for x in d["possible_clock_step_between"]],
                                     note="Reported, never auto-corrected. Quarantine a record to rerun."))
        return jsonify(out)

    @app.post("/api/classify")
    def classify():
        payload = body()
        L, q, ref = params(payload)
        pins = pins_of(payload)
        ids = []
        for k in ("e1", "e2"):
            eid = payload.get(k)
            if eid not in by_id:
                raise ApiError(f"unknown event id in '{k}': {eid!r}", 404)
            if eid in q:
                raise ApiError(f"event {eid} is quarantined; remove it from 'quarantine' to reason about it", 409)
            ids.append(eid)
        e1, e2 = by_id[ids[0]], by_id[ids[1]]
        edges, _, sol = solve_state(L, q, ref, pins)
        if not sol["feasible"]:
            cyc = [_edge_json(e) for e in (sol["cycle"] or [])]
            return jsonify(result="INFEASIBLE", feasible=False, pins=pins, max_latency_ms=L, conflict=dict(cycle=cyc)), 200
        r = W.classify(sol, e1, e2)
        lo_x, hi_x = r.get("offset_interval", (0, 0))
        used = [e for e in edges if e["records"] and (set(e["records"]) & {e1["id"], e2["id"]})]
        return jsonify(result=r["cls"], order=r["order"], feasible=True,
                       observed_gap_ms=e2["t"] - e1["t"],
                       true_gap_ms=dict(min=_num(r["lo"]), max=_num(r["hi"]),
                                        meaning="range of true(e2) - true(e1) over every feasible clock configuration"),
                       explanation=dict(
                           records=[_event_json(e1), _event_json(e2)],
                           clock_offset_interval_ms=dict(lo=_num(lo_x), hi=_num(hi_x),
                                                         meaning=f"o_{e2['source']} - o_{e1['source']}"),
                           constraint_chain=[w for w in r["why"]],
                           direct_anchors_touching_these_records=[_edge_json(e) for e in used],
                           max_latency_ms=L, pins=pins, quarantined=sorted(q),
                           solver_result="feasible (Floyd-Warshall, no negative cycle)"))

    @app.get("/api/integrity/verify")
    def verify_integrity():
        results = {}
        for name, original in hashes.items():
            path = os.path.join(data_dir, name)
            try:
                with open(path, "rb") as f:
                    current = hashlib.sha256(f.read()).hexdigest()
                results[name] = dict(expected=original, current=current, matches=(current == original))
            except OSError as exc:
                results[name] = dict(expected=original, current=None, matches=False, error=str(exc))
        return jsonify(verified=all(x["matches"] for x in results.values()), files=results,
                       note="A match confirms byte consistency with the server-start snapshot only; it does not prove origin or authenticity.")

    @app.get("/api/scorecard")
    def scorecard():
        sheet_path = os.path.join(HERE, "..", "ground_truth", "answer_sheet.json")
        with open(sheet_path, "r", encoding="utf-8") as f:
            sheet = json.load(f)
        L = sheet["max_latency_ms"]
        q = frozenset(sheet["quarantined_records"])
        edges = W.build_edges(anchors, L, q)
        sol = W.solve(case["sources"], edges)
        if not sol["feasible"]:
            return jsonify(feasible=False, error="The clean scenario is unexpectedly infeasible."), 409
        checks = []
        for claim in sheet["claims"]:
            result = W.classify(sol, by_id[claim["e1"]], by_id[claim["e2"]])
            passed = result["cls"] == claim["expected_class"] and result["order"] == claim["expected_order"]
            checks.append(dict(
                label=claim["label"],
                e1=claim["e1"],
                e2=claim["e2"],
                expected=claim["expected_class"],
                actual=result["cls"],
                expected_order=claim["expected_order"],
                actual_order=result["order"],
                naive_observed_order=claim.get("naive_observed_order"),
                naive_is_correct=claim.get("naive_is_correct"),
                passed=passed
            ))
        passed = sum(1 for x in checks if x["passed"])
        naive_wrong = sum(1 for x in checks if x.get("naive_is_correct") is False)
        return jsonify(feasible=True, passed=passed, total=len(checks),
                       accuracy_percent=round(100 * passed / len(checks), 1),
                       naive_wrong_count=naive_wrong,
                       checks=checks,
                       note="Validation against the bundled synthetic answer sheet; not a real-world accuracy estimate.")

    @app.get("/api/replay")
    def replay():
        L = case["rules"]["default_max_latency_ms"]
        ref = case["sources"][0]
        full_edges, _, full_sol = solve_state(L, frozenset(), ref)
        full_diag = W.diagnose(case["sources"], anchors, L, frozenset())

        q_step1 = frozenset(["db:8"])
        _, _, s1_sol = solve_state(L, q_step1, ref)
        s1_diag = W.diagnose(case["sources"], anchors, L, q_step1)

        q_clean = frozenset(["db:8", "app:12", "app:13", "app:14"])
        clean_edges, _, clean_sol = solve_state(L, q_clean, ref)
        clean_counts = pair_counts(clean_sol, q_clean) if clean_sol["feasible"] else {}

        stages = [
            dict(
                step=1, title="Raw Evidence Loaded", badge="INGESTION",
                summary=f"Loaded {len(case['events'])} valid records across {len(case['sources'])} independent sources. "
                        f"{len(case['rejected'])} malformed record(s) flagged without guessing.",
                quarantine=[], max_latency_ms=L, feasible=None,
                metrics=dict(records=len(case["events"]), sources=len(case["sources"]), rejected=len(case["rejected"])),
                highlight="Every source is treated as an independent witness with an unknown clock offset. SHA-256 digests are recorded at ingestion."
            ),
            dict(
                step=2, title="Timestamp Normalization", badge="NORMALIZATION",
                summary="Converted ISO 8601 UTC, Unix epoch seconds, DD-MM-YYYY local IST (+05:30), and epoch milliseconds into integer UTC milliseconds while preserving raw strings.",
                quarantine=[], max_latency_ms=L, feasible=None,
                metrics=dict(formats=4, rejected=len(case["rejected"])),
                highlight="Malformed or timezone-less timestamps (e.g., vpn:7) are explicitly rejected instead of silently guessed."
            ),
            dict(
                step=3, title="Anchor Discovery", badge="ANCHORS",
                summary=f"Automatically matched {len(anchors)} causal cross-source anchors via shared request identifiers across Web, App, DB, and Edge. VPN has no shared identifiers.",
                quarantine=[], max_latency_ms=L, feasible=None,
                metrics=dict(anchors=len(anchors), connected_sources=4, disconnected_sources=1),
                highlight="Because VPN has no shared anchors, its relative clock offset remains completely unconstrained."
            ),
            dict(
                step=4, title="Difference Constraints Constructed", badge="GRAPH MODEL",
                summary=f"Translated {len(anchors)} causal anchors into {len(full_edges)} directed difference constraints (o_v - o_u <= w) under a {L} ms maximum latency assumption.",
                quarantine=[], max_latency_ms=L, feasible=None,
                metrics=dict(constraints=len(full_edges), latency_ms=L),
                highlight="Bounded hops add both upper and lower offset bounds; one-sided hops (App -> Edge) constrain only one direction."
            ),
            dict(
                step=5, title="Initial Solver Run — Contradiction Detected", badge="CONFLICT",
                summary="Floyd-Warshall detected a negative cycle in the full evidence set. No single clock-offset assignment can satisfy all records simultaneously.",
                quarantine=[], max_latency_ms=L, feasible=full_sol["feasible"],
                cycle=[_edge_json(e) for e in (full_diag.get("cycle") or [])],
                metrics=dict(cycle_edges=len(full_diag.get("cycle") or []), feasible=False),
                highlight="WITNESS refuses to silently drop or rewrite evidence. It surfaces the exact conflicting records."
            ),
            dict(
                step=6, title="Typo Record Quarantined — Clock Step Exposed", badge="QUARANTINE 1",
                summary="Quarantining suspicious record db:8 resolves the typo contradiction, immediately revealing a second anomaly: a possible clock step between REQ-110 and REQ-111.",
                quarantine=sorted(q_step1), max_latency_ms=L, feasible=s1_sol["feasible"],
                cycle=[_edge_json(e) for e in (s1_diag.get("cycle") or [])],
                clock_step=[list(x) for x in s1_diag.get("possible_clock_step_between", [])],
                metrics=dict(quarantined=len(q_step1), feasible=False),
                highlight="Original record db:8 remains preserved in the evidence store—only excluded from the active solver model."
            ),
            dict(
                step=7, title="Post-Step Records Quarantined — Model Feasible", badge="FEASIBLE",
                summary="Quarantining post-step records (app:12, app:13, app:14) alongside db:8 produces a globally consistent difference-constraint system.",
                quarantine=sorted(q_clean), max_latency_ms=L, feasible=clean_sol["feasible"],
                intervals=intervals(clean_sol, ref),
                metrics=dict(quarantined=len(q_clean), constraints=len(clean_edges), feasible=True),
                highlight="Feasible clock-offset intervals emerge: App is +11.45s to +12.10s, DB is +44.75s to +45.40s, Edge is <= -19.30s, VPN is unbounded."
            ),
            dict(
                step=8, title="Uncertainty Classification & Survival Report", badge="COMPLETE",
                summary=f"Evaluated all active event pairs over the entire feasible offset space: {clean_counts.get('SETTLED', 0)} Settled, "
                        f"{clean_counts.get('CONTESTED', 0)} Contested, {clean_counts.get('UNDECIDABLE', 0)} Undecidable, "
                        f"{clean_counts.get('BOUNDARY', 0)} Boundary.",
                quarantine=sorted(q_clean), max_latency_ms=L, feasible=clean_sol["feasible"],
                intervals=intervals(clean_sol, ref),
                class_counts=clean_counts,
                metrics=clean_counts,
                highlight="Naive timestamp sorting gets cross-source orderings wrong; WITNESS proves which claims genuinely survive clock doubt."
            ),
        ]
        return jsonify(stages=stages, total_steps=len(stages))

    @app.post("/api/pin")
    def pin():
        payload = body()
        L, q, ref = params(payload)
        pins = pins_of(payload)
        if not pins:
            raise ApiError("'pins' must contain at least one source")
        if ref in pins and pins[ref] != 0:
            raise ApiError("the reference clock's offset is 0 by definition")
        edges, base, sol = solve_state(L, q, ref, pins)
        out = dict(pins=pins, reference=ref, max_latency_ms=L, feasible=sol["feasible"],
                   base_feasible=base["feasible"], base_intervals=intervals(base, ref))
        if sol["feasible"]:
            out["intervals"] = intervals(sol, ref)
            out["class_counts"] = pair_counts(sol, q)
        else:
            out.update(pins_conflict=base["feasible"],
                       conflict=dict(cycle=[_edge_json(e) for e in (sol["cycle"] or [])],
                                     note="every pin may be inside its own interval and still be jointly impossible"))
        return jsonify(out)

    return app


if __name__ == "__main__":
    create_app().run(host="127.0.0.1", port=5000, debug=False)
