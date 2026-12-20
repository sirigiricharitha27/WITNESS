"""WITNESS core engine: evidence-constrained temporal reasoning.

Model
-----
Each source s has an unknown constant clock offset o_s:  observed = true + o_s.
A causal anchor (same request id, known event order) says  true(to) >= true(from)
and, if the hop is bounded by an investigator-supplied max latency L,
true(to) - true(from) <= L.  With x = o_to - o_from and d = obs(to) - obs(from):

    0 <= d - x <= L      =>   x <= d      and      x >= d - L

Both are difference constraints (x_v - x_u <= w), solved with Floyd-Warshall
(<=10 sources). A negative cycle means the evidence is contradictory.
Nothing is ever silently corrected or deleted: records are only excluded when the
investigator quarantines them.
"""
import csv
import json
import os
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation

INF = float("inf")
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


class TimeParseError(ValueError):
    pass


# ----------------------------------------------------------------- ingestion
def parse_time(raw, spec):
    """Return integer UTC epoch milliseconds, or raise TimeParseError (never guess)."""
    s = "" if raw is None else str(raw).strip()
    if not s:
        raise TimeParseError("missing timestamp")
    fmt = spec["time_format"]
    try:
        if fmt == "epoch_seconds":
            return int((Decimal(s) * 1000).to_integral_value())
        if fmt == "epoch_millis":
            return int(Decimal(s))
        if fmt == "iso8601":
            dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                raise TimeParseError("ISO timestamp without timezone; refusing to guess")
        else:
            dt = datetime.strptime(s, fmt)
            if "assumed_utc_offset_minutes" not in spec:
                raise TimeParseError("local time with no declared UTC offset; refusing to guess")
            dt = dt.replace(tzinfo=timezone(timedelta(minutes=spec["assumed_utc_offset_minutes"])))
    except (InvalidOperation, ValueError) as exc:
        if isinstance(exc, TimeParseError):
            raise
        raise TimeParseError(f"unparseable timestamp {s!r}: {exc}")
    return (dt - EPOCH) // timedelta(milliseconds=1)


def load_case(data_dir):
    """-> dict(sources, events, rejected, rules). Preserves original record + timestamp."""
    with open(os.path.join(data_dir, "manifest.json")) as f:
        manifest = json.load(f)
    with open(os.path.join(data_dir, "rules.json")) as f:
        rules = json.load(f)
    events, rejected = [], []
    for spec in manifest["sources"]:
        path = os.path.join(data_dir, spec["file"])
        if spec["kind"] == "csv":
            with open(path, newline="") as f:
                records = list(csv.DictReader(f))
        else:
            with open(path) as f:
                records = json.load(f, parse_float=Decimal)
        for n, rec in enumerate(records, 1):
            eid = f'{spec["id"]}:{n}'
            raw_time = rec.get(spec["time_field"])
            try:
                t = parse_time(raw_time, spec)
            except TimeParseError as exc:
                rejected.append(dict(id=eid, source=spec["id"], row=n, reason=str(exc), raw=_plain(rec)))
                continue
            rf = spec.get("request_field")
            events.append(dict(id=eid, source=spec["id"], row=n, file=spec["file"],
                               raw=_plain(rec), raw_time=str(raw_time), t=t,
                               event=rec.get(spec["event_field"]),
                               req=(rec.get(rf) or "") if rf else ""))
    return dict(sources=[s["id"] for s in manifest["sources"]], labels={s["id"]: s["label"] for s in manifest["sources"]},
                events=events, rejected=rejected, rules=rules)


def _plain(rec):
    return {k: (str(v) if isinstance(v, Decimal) else v) for k, v in rec.items()}


# ----------------------------------------------------------- anchors / edges
def build_anchors(events, rules):
    idx = {}
    for e in events:
        if e["req"]:
            idx.setdefault((e["source"], e["event"], e["req"]), []).append(e)
    reqs = sorted({e["req"] for e in events if e["req"]})
    anchors, warnings = [], []
    for hop in rules["hops"]:
        (s1, t1), (s2, t2) = hop["from"], hop["to"]
        for r in reqs:
            a, b = idx.get((s1, t1, r), []), idx.get((s2, t2, r), [])
            if not a or not b:
                continue
            if len(a) > 1 or len(b) > 1:
                warnings.append(f"{hop['name']} {r}: duplicate matching records, anchor skipped (ambiguous)")
                continue
            anchors.append(dict(hop=hop["name"], req=r, frm=a[0], to=b[0], bounded=hop["bounded"]))
    return anchors, warnings


def build_edges(anchors, max_latency_ms, quarantine=frozenset()):
    """Edge (u->v, w) encodes  o_v - o_u <= w."""
    edges = []
    for a in anchors:
        f, t = a["frm"], a["to"]
        if f["id"] in quarantine or t["id"] in quarantine or f["source"] == t["source"]:
            continue
        d = t["t"] - f["t"]
        base = dict(hop=a["hop"], req=a["req"], records=[f["id"], t["id"]])
        edges.append(dict(base, u=f["source"], v=t["source"], w=d, kind="upper",
                          why=f"{a['hop']} {a['req']}: {f['id']} must not be after {t['id']} (true order)"))
        if a["bounded"]:
            edges.append(dict(base, u=t["source"], v=f["source"], w=max_latency_ms - d, kind="lower",
                              why=f"{a['hop']} {a['req']}: gap {f['id']}->{t['id']} assumed <= {max_latency_ms} ms"))
    return edges


# -------------------------------------------------------------------- solver
def solve(sources, edges):
    best = {}
    for e in edges:
        k = (e["u"], e["v"])
        if k not in best or e["w"] < best[k]["w"]:
            best[k] = e
    ix = {s: i for i, s in enumerate(sources)}
    n = len(sources)
    D = [[INF] * n for _ in range(n)]
    nx = [[None] * n for _ in range(n)]
    for i in range(n):
        D[i][i] = 0
    for (u, v), e in best.items():
        i, j = ix[u], ix[v]
        if e["w"] < D[i][j]:
            D[i][j], nx[i][j] = e["w"], j
    for k in range(n):
        for i in range(n):
            if D[i][k] == INF:
                continue
            for j in range(n):
                if D[k][j] == INF:
                    continue
                if D[i][k] + D[k][j] < D[i][j]:
                    D[i][j] = D[i][k] + D[k][j]
                    nx[i][j] = nx[i][k]
    feasible = all(D[i][i] >= 0 for i in range(n))
    return dict(sources=list(sources), ix=ix, D=D, nx=nx, best=best, feasible=feasible,
                cycle=None if feasible else _negative_cycle(sources, best))


def _negative_cycle(sources, best):
    """Bellman-Ford with predecessor tracking -> list of edges forming a negative cycle."""
    dist = {s: 0 for s in sources}
    pred = {}
    last = None
    for _ in range(len(sources)):
        last = None
        for (u, v), e in best.items():
            if dist[u] + e["w"] < dist[v]:
                dist[v] = dist[u] + e["w"]
                pred[v] = u
                last = v
        if last is None:
            return None
    x = last
    for _ in range(len(sources)):
        x = pred[x]
    cyc, cur = [], x
    while True:
        cyc.append(best[(pred[cur], cur)])
        cur = pred[cur]
        if cur == x:
            break
    return list(reversed(cyc))


def _path(sol, a, b):
    """Edges on the shortest u->v path (the evidence behind a bound)."""
    i, j = sol["ix"][a], sol["ix"][b]
    out = []
    while i != j:
        k = sol["nx"][i][j]
        out.append(sol["best"][(sol["sources"][i], sol["sources"][k])])
        i = k
    return out


def offset_bounds(sol, a, b):
    """Feasible interval of x = o_b - o_a (None ends are +-inf)."""
    i, j = sol["ix"][a], sol["ix"][b]
    return -sol["D"][j][i], sol["D"][i][j]


def offset_intervals(sol, ref):
    """Feasible interval of every source's offset relative to the reference clock."""
    return {s: (0, 0) if s == ref else offset_bounds(sol, ref, s) for s in sol["sources"]}


def fix_offsets(sources, edges, fixed, ref):
    """Joint slider check: pin o_s - o_ref for chosen sources; re-solve the WHOLE system.

    A value inside a source's individual interval can still be jointly infeasible.
    """
    extra = []
    for s, v in fixed.items():
        extra.append(dict(hop="SLIDER", req="-", records=[], u=ref, v=s, w=v, kind="upper", why=f"investigator fixed {s} offset = {v} ms"))
        extra.append(dict(hop="SLIDER", req="-", records=[], u=s, v=ref, w=-v, kind="lower", why=f"investigator fixed {s} offset = {v} ms"))
    return solve(sources, edges + extra)


# ------------------------------------------------------------ classification
def classify(sol, e1, e2):
    """Is e1 before e2 in TRUE time, over every feasible clock configuration?"""
    d = e2["t"] - e1["t"]
    if e1["source"] == e2["source"]:
        if d > 0:
            return dict(cls="SETTLED", order="e1<e2", lo=d, hi=d, why=["same clock (constant-offset assumption)"])
        if d < 0:
            return dict(cls="SETTLED", order="e2<e1", lo=d, hi=d, why=["same clock (constant-offset assumption)"])
        return dict(cls="SIMULTANEOUS", order=None, lo=0, hi=0, why=["identical timestamps on one clock"])
    Lx, Ux = offset_bounds(sol, e1["source"], e2["source"])
    lo = d - Ux if Ux != INF else -INF       # min of true(e2) - true(e1)
    hi = d - Lx if Lx != -INF else INF       # max of true(e2) - true(e1)
    ev = [x["why"] for x in (_path(sol, e1["source"], e2["source"]) if Ux != INF else [])] + \
         [x["why"] for x in (_path(sol, e2["source"], e1["source"]) if Lx != -INF else [])]
    r = dict(lo=lo, hi=hi, offset_interval=(Lx, Ux), why=ev)
    if lo == -INF and hi == INF:
        return dict(r, cls="UNDECIDABLE", order=None)
    if lo > 0:
        return dict(r, cls="SETTLED", order="e1<e2")
    if hi < 0:
        return dict(r, cls="SETTLED", order="e2<e1")
    if lo == 0 and hi == 0:
        return dict(r, cls="SIMULTANEOUS", order=None)
    if lo == 0:
        return dict(r, cls="BOUNDARY", order="e1<=e2")
    if hi == 0:
        return dict(r, cls="BOUNDARY", order="e2<=e1")
    return dict(r, cls="CONTESTED", order=None)


# ----------------------------------------------------------------- diagnosis
def diagnose(sources, anchors, max_latency_ms, quarantine=frozenset()):
    """Explain infeasibility: conflict cycle, single-record fixes, possible clock step."""
    edges = build_edges(anchors, max_latency_ms, quarantine)
    sol = solve(sources, edges)
    if sol["feasible"]:
        return dict(feasible=True)
    recs = sorted({r for e in edges for r in e["records"]})
    single = [r for r in recs if solve(sources, build_edges(anchors, max_latency_ms, quarantine | {r}))["feasible"]]
    reqs = sorted({e["req"] for e in edges})
    splits = []
    for k in range(1, len(reqs)):
        a, b = set(reqs[:k]), set(reqs[k:])
        if solve(sources, [e for e in edges if e["req"] in a])["feasible"] and \
           solve(sources, [e for e in edges if e["req"] in b])["feasible"]:
            splits.append((reqs[k - 1], reqs[k]))
    return dict(feasible=False, cycle=sol["cycle"], single_record_fixes=single, possible_clock_step_between=splits)


def analyse(case, max_latency_ms=None, quarantine=frozenset()):
    L = case["rules"]["default_max_latency_ms"] if max_latency_ms is None else max_latency_ms
    anchors, warnings = build_anchors(case["events"], case["rules"])
    edges = build_edges(anchors, L, frozenset(quarantine))
    sol = solve(case["sources"], edges)
    return dict(L=L, anchors=anchors, warnings=warnings, edges=edges, solution=sol,
                active=[e for e in case["events"] if e["id"] not in quarantine])
