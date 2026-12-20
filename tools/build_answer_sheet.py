#!/usr/bin/env python3
"""Build ground_truth/answer_sheet.json.

Independent of the engine: constraints come from the generator's own record of
observed times (not from parsing the log files), and bounds come from scipy's
linear-programming solver instead of Floyd-Warshall. The engine must reproduce
these answers exactly (tests/test_engine.py).
"""
import json, os, sys
from scipy.optimize import linprog

HERE = os.path.dirname(os.path.abspath(__file__))
GT = os.path.join(HERE, "..", "ground_truth")
DATA = os.path.join(HERE, "..", "data")
INF = float("inf")
SRC = ["web", "app", "db", "edge", "vpn"]


def lp_anchor_rows(truth, rules, L, quarantine):
    ev = truth["events"]
    by = {}
    for eid, e in ev.items():
        if e["req"] and eid not in quarantine:
            by[(e["source"], e["event"], e["req"])] = e["observed_ms"]
    rows = []   # (coeff vector over SRC, rhs):  coeff . o <= rhs
    for hop in rules["hops"]:
        (s1, t1), (s2, t2) = hop["from"], hop["to"]
        for r in sorted({k[2] for k in by}):
            if (s1, t1, r) in by and (s2, t2, r) in by and s1 != s2:
                d = by[(s2, t2, r)] - by[(s1, t1, r)]
                v = [0] * len(SRC); v[SRC.index(s2)] += 1; v[SRC.index(s1)] -= 1
                rows.append((v, d))                       # o_to - o_from <= d
                if hop["bounded"]:
                    rows.append(([-c for c in v], L - d))  # o_from - o_to <= L - d
    return rows


def lp_bounds(rows, a, b):
    """min / max of o_b - o_a  (None => unbounded)."""
    A = [r[0] for r in rows]; ub = [r[1] for r in rows]
    bounds = [(0, 0) if s == "web" else (None, None) for s in SRC]
    c = [0] * len(SRC); c[SRC.index(b)] += 1; c[SRC.index(a)] -= 1
    out = []
    for sign in (1, -1):
        res = linprog([sign * x for x in c], A_ub=A, b_ub=ub, bounds=bounds, method="highs")
        if res.status == 3:
            out.append(-INF if sign == 1 else INF)
        elif res.status == 0:
            out.append(round(sign * res.fun, 3))
        else:
            return None   # infeasible
    return out[0], out[1]


def lp_classify(rows, e1, e2):
    d = e2["observed_ms"] - e1["observed_ms"]
    if e1["source"] == e2["source"]:
        return ("SETTLED", "e1<e2") if d > 0 else (("SETTLED", "e2<e1") if d < 0 else ("SIMULTANEOUS", None))
    Lx, Ux = lp_bounds(rows, e1["source"], e2["source"])
    lo = d - Ux if Ux != INF else -INF
    hi = d - Lx if Lx != -INF else INF
    if lo == -INF and hi == INF: return "UNDECIDABLE", None
    if lo > 0: return "SETTLED", "e1<e2"
    if hi < 0: return "SETTLED", "e2<e1"
    if lo == 0 and hi == 0: return "SIMULTANEOUS", None
    if lo == 0: return "BOUNDARY", "e1<=e2"
    if hi == 0: return "BOUNDARY", "e2<=e1"
    return "CONTESTED", None


def find(ev, source, event, req="", nth=1):
    hits = sorted([(e["true_ms"], i) for i, e in ev.items()
                   if e["source"] == source and e["event"] == event and e["req"] == req])
    return hits[nth - 1][1]


# designed story claims: (label, intent, (source,event,req[,nth]), (source,event,req[,nth]))
STORY = [
    ("Same clock: web receives REQ-101 then responds", "SETTLED",
     ("web", "REQUEST_RECEIVED", "REQ-101"), ("web", "RESPONSE_SENT", "REQ-101")),
    ("Anchored hop: web receives REQ-102, app handles REQ-102", "SETTLED",
     ("web", "REQUEST_RECEIVED", "REQ-102"), ("app", "REQUEST_HANDLED", "REQ-102")),
    ("Naive order WRONG but provable: app handles REQ-105 vs web receives REQ-106", "SETTLED",
     ("web", "REQUEST_RECEIVED", "REQ-106"), ("app", "REQUEST_HANDLED", "REQ-105")),
    ("Overlapping requests: app handles REQ-103 vs web receives REQ-104", "CONTESTED",
     ("app", "REQUEST_HANDLED", "REQ-103"), ("web", "REQUEST_RECEIVED", "REQ-104")),
    ("Overlapping requests: web receives REQ-110 vs db finishes REQ-109", "CONTESTED",
     ("web", "REQUEST_RECEIVED", "REQ-110"), ("db", "QUERY_COMPLETED", "REQ-109")),
    ("One-sided anchor settles forward: app handles REQ-103 before edge heartbeat", "SETTLED",
     ("app", "REQUEST_HANDLED", "REQ-103"), ("edge", "HEARTBEAT", "", 2)),
    ("One-sided anchor cannot settle backward: edge heartbeat vs app handles REQ-103", "CONTESTED",
     ("edge", "HEARTBEAT", "", 1), ("app", "REQUEST_HANDLED", "REQ-103")),
    ("Disconnected source: VPN login vs web receives REQ-103", "UNDECIDABLE",
     ("vpn", "LOGIN_SUCCESS", "", 1), ("web", "REQUEST_RECEIVED", "REQ-103")),
    ("Disconnected source: VPN login vs db checkpoint", "UNDECIDABLE",
     ("vpn", "LOGIN_SUCCESS", "", 2), ("db", "CHECKPOINT", "", 1)),
    ("Same clock inside disconnected source: VPN login then logout", "SETTLED",
     ("vpn", "LOGIN_SUCCESS", "", 1), ("vpn", "LOGOUT", "", 1)),
]


def main():
    truth = json.load(open(os.path.join(GT, "generator_truth.json")))
    rules = json.load(open(os.path.join(DATA, "rules.json")))
    ev = truth["events"]
    pl = truth["planted"]
    quarantine = {pl["typo_record"], *pl["step_records"]}
    L = rules["default_max_latency_ms"]
    rows = lp_anchor_rows(truth, rules, L, quarantine)

    claims = []
    for label, intent, a, b in STORY:
        i1, i2 = find(ev, *a), find(ev, *b)
        cls, order = lp_classify(rows, ev[i1], ev[i2])
        true_first = "e1<e2" if ev[i1]["true_ms"] < ev[i2]["true_ms"] else ("e2<e1" if ev[i1]["true_ms"] > ev[i2]["true_ms"] else "tie")
        naive = "e1<e2" if ev[i1]["observed_ms"] < ev[i2]["observed_ms"] else "e2<e1"
        claims.append(dict(label=label, intent=intent, e1=i1, e2=i2, expected_class=cls, expected_order=order,
                           true_order=true_first, naive_observed_order=naive, naive_is_correct=(naive == true_first)))
        flag = "" if cls == intent else "   <-- MISMATCH WITH DESIGN INTENT"
        print(f"{cls:12s} {str(order):7s} true={true_first} naive={naive} {label}{flag}")

    # automatically discover a BOUNDARY claim (tightest anchored pair) so the sheet covers it
    ids = [i for i in ev if i not in quarantine]
    found = None
    for i in ids:
        for j in ids:
            if i == j or ev[i]["source"] == ev[j]["source"] or ev[i]["req"] != ev[j]["req"] or not ev[i]["req"]:
                continue
            cls, order = lp_classify(rows, ev[i], ev[j])
            if cls == "BOUNDARY":
                found = (i, j, cls, order); break
        if found: break
    if found:
        i, j, cls, order = found
        t = "e1<e2" if ev[i]["true_ms"] < ev[j]["true_ms"] else "e2<e1"
        n = "e1<e2" if ev[i]["observed_ms"] < ev[j]["observed_ms"] else "e2<e1"
        claims.append(dict(label=f"Tightest anchor: {i} vs {j} (ordered but simultaneity not excluded)", intent="BOUNDARY",
                           e1=i, e2=j, expected_class=cls, expected_order=order, true_order=t,
                           naive_observed_order=n, naive_is_correct=(n == t)))
        print(f"{cls:12s} {order:7s} true={t} naive={n} boundary claim {i} vs {j}")
    else:
        print("no boundary claim found")

    sheet = dict(
        max_latency_ms=L,
        quarantined_records=sorted(quarantine),
        note="Expected classes come from an independent LP over the generator's observed times; "
             "true_order comes from the generator's hidden true times.",
        states={
            "S0_full": dict(quarantine=[], expected="INFEASIBLE"),
            "S1_typo_only_present": dict(quarantine=pl["step_records"], expected="INFEASIBLE",
                                         single_record_fixes=[pl["typo_record"]]),
            "S2_step_only_present": dict(quarantine=[pl["typo_record"]], expected="INFEASIBLE",
                                         possible_clock_step_between=[["REQ-110", "REQ-111"]]),
            "S3_clean": dict(quarantine=sorted(quarantine), expected="FEASIBLE"),
        },
        true_offsets_ms=truth["true_offset_ms"],
        claims=claims)
    json.dump(sheet, open(os.path.join(GT, "answer_sheet.json"), "w"), indent=1)
    wrong = sum(1 for c in claims if not c["naive_is_correct"])
    print(f"\n{len(claims)} claims; naive observed-time order is wrong for {wrong}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
