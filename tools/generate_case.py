#!/usr/bin/env python3
"""Generate the FICTIONAL WITNESS case (all data synthetic).

Writes five log files + manifest + rules into ../data and the hidden
generator truth (true offsets, true event times, planted faults) into
../ground_truth/generator_truth.json.

Everything is integer milliseconds so equality/boundary tests are exact.
Convention: observed_time = true_time + offset(source).
"""
import csv, json, os
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "..", "data")
TRUTH = os.path.join(HERE, "..", "ground_truth")
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
BASE_MS = (datetime(2026, 12, 5, 9, 0, 0, tzinfo=timezone.utc) - EPOCH) // timedelta(milliseconds=1)

TRUE_OFFSET = {"web": 0, "app": 12000, "db": 45000, "edge": -20000, "vpn": 7000}
APP_STEP_AT = 64000      # true ms after BASE: app clock steps forward (NTP jump)
APP_STEP = 30000
TYPO_REQ, TYPO_SHIFT = "REQ-107", 240000   # db timestamp typo (+4 min)
IST_MIN = 330            # db + edge write LOCAL time (UTC+05:30); declared in manifest

# id, true start, gap web->app, gap app->db, gap db->web, gap app->edge push (or None)
REQUESTS = [
    ("REQ-101", 0,     300, 450, 250, None),
    ("REQ-102", 7000,  210, 600, 420, None),
    ("REQ-103", 15000, 150, 900, 300, 800),
    ("REQ-104", 15300, 100, 500, 600, None),   # overlaps REQ-103
    ("REQ-105", 24000, 400, 300, 700, 1200),
    ("REQ-106", 33000, 250, 1000, 350, None),
    ("REQ-107", 41000, 500, 350, 500, None),   # db timestamp typo planted here
    ("REQ-108", 50000, 180, 700, 900, None),
    ("REQ-109", 58000, 320, 420, 380, 600),
    ("REQ-110", 58400, 260, 650, 500, None),   # overlaps REQ-109
    ("REQ-111", 67000, 350, 550, 450, None),   # after app clock step
    ("REQ-112", 75000, 200, 800, 300, None),   # after app clock step
]
NOISE = [  # source, event, true ms after BASE
    ("web", "HEALTH_CHECK", 3500), ("web", "HEALTH_CHECK", 20000), ("web", "HEALTH_CHECK", 62000),
    ("app", "GC_PAUSE", 29000), ("app", "GC_PAUSE", 70000),
    ("db", "CHECKPOINT", 36000), ("db", "CHECKPOINT", 70000),
    ("edge", "HEARTBEAT", 10000), ("edge", "HEARTBEAT", 45000), ("edge", "HEARTBEAT", 72000),
]
VPN = [("LOGIN_SUCCESS", "u-ravi", 14800), ("LOGIN_FAILED", "u-meera", 22000),
       ("LOGIN_SUCCESS", "u-meera", 22900), ("LOGOUT", "u-ravi", 40000),
       ("LOGIN_SUCCESS", "u-ravi", 59000), ("LOGOUT", "u-meera", 74000)]


def off(src, true_rel):
    o = TRUE_OFFSET[src]
    if src == "app" and true_rel >= APP_STEP_AT:
        o += APP_STEP
    return o


def iso(ms, minutes=0):
    dt = EPOCH + timedelta(milliseconds=ms + minutes * 60000)
    sfx = "Z" if minutes == 0 else ("%+03d:%02d" % (minutes // 60, minutes % 60))
    return dt.strftime("%Y-%m-%dT%H:%M:%S") + ".%03d" % (ms % 1000) + sfx


def db_fmt(ms):
    dt = EPOCH + timedelta(milliseconds=ms + IST_MIN * 60000)
    return dt.strftime("%d-%m-%Y %H:%M:%S") + ".%03d" % (ms % 1000)


def main():
    ev = {s: [] for s in TRUE_OFFSET}   # per source: dict(true_rel, event, req, extra)
    for rid, st, g1, g2, g3, ge in REQUESTS:
        t1, t2, t3, t4 = st, st + g1, st + g1 + g2, st + g1 + g2 + g3
        ev["web"].append(dict(t=t1, event="REQUEST_RECEIVED", req=rid))
        ev["app"].append(dict(t=t2, event="REQUEST_HANDLED", req=rid))
        ev["db"].append(dict(t=t3, event="QUERY_COMPLETED", req=rid))
        ev["web"].append(dict(t=t4, event="RESPONSE_SENT", req=rid))
        if ge is not None:
            ev["edge"].append(dict(t=t2 + ge, event="PUSH_RECEIVED", req=rid))
    for s, e, t in NOISE:
        ev[s].append(dict(t=t, event=e, req=""))
    for e, u, t in VPN:
        ev["vpn"].append(dict(t=t, event=e, req="", user=u))
    ev["vpn"].append(dict(t=None, event="LOGIN_SUCCESS", req="", user="u-ravi", malformed=True))

    truth_events, planted = {}, {}
    rows = {}
    for s in ev:   # log files are written in TRUE order
        lst = sorted(ev[s], key=lambda x: (x["t"] is None, x["t"] if x["t"] is not None else 0))
        out = []
        for n, e in enumerate(lst, 1):
            eid = f"{s}:{n}"
            if e["t"] is None:
                obs = None
                planted["malformed_record"] = eid
            else:
                obs = BASE_MS + e["t"] + off(s, e["t"])
                if s == "db" and e["req"] == TYPO_REQ and e["event"] == "QUERY_COMPLETED":
                    obs += TYPO_SHIFT
                    planted["typo_record"] = eid
                truth_events[eid] = dict(source=s, event=e["event"], req=e["req"],
                                         true_ms=BASE_MS + e["t"], observed_ms=obs)
            e["obs"], e["eid"] = obs, eid
            out.append(e)
        rows[s] = out
    planted["step_records"] = [e["eid"] for e in rows["app"]
                               if e["t"] >= APP_STEP_AT]

    os.makedirs(DATA, exist_ok=True)
    os.makedirs(TRUTH, exist_ok=True)
    with open(os.path.join(DATA, "web_gateway.csv"), "w", newline="") as f:
        w = csv.writer(f); w.writerow(["timestamp", "event", "request_id", "client_ip", "path"])
        for e in rows["web"]:
            w.writerow([iso(e["obs"]), e["event"], e["req"], "10.20.0.%d" % (10 + len(e["req"]) % 7 if e["req"] else 1),
                        "/api/orders" if e["req"] else "/healthz"])
    with open(os.path.join(DATA, "app_server.json"), "w") as f:
        json.dump([dict(ts=e["obs"] / 1000, evt=e["event"], req=e["req"] or None, worker="w%d" % (1 + i % 3))
                   for i, e in enumerate(rows["app"])], f, indent=1)
    with open(os.path.join(DATA, "db_audit.csv"), "w", newline="") as f:
        w = csv.writer(f); w.writerow(["ts_local", "action", "request_ref", "table_name"])
        for e in rows["db"]:
            w.writerow([db_fmt(e["obs"]), e["event"], e["req"], "orders" if e["req"] else "-"])
    with open(os.path.join(DATA, "edge_agent.json"), "w") as f:
        json.dump([dict(time=iso(e["obs"], IST_MIN), kind=e["event"], req_id=e["req"] or None, host="edge-01")
                   for e in rows["edge"]], f, indent=1)
    with open(os.path.join(DATA, "vpn_gateway.csv"), "w", newline="") as f:
        w = csv.writer(f); w.writerow(["epoch_ms", "event", "user", "src_ip"])
        for e in rows["vpn"]:
            w.writerow(["" if e["obs"] is None else e["obs"], e["event"], e["user"], "198.51.100.%d" % (len(e["user"]) + 20)])

    manifest = {"case": "CASE-WITNESS-001 (FICTIONAL, synthetic data only)", "sources": [
        {"id": "web", "label": "Web gateway", "file": "web_gateway.csv", "kind": "csv",
         "time_field": "timestamp", "time_format": "iso8601", "event_field": "event", "request_field": "request_id"},
        {"id": "app", "label": "App server", "file": "app_server.json", "kind": "json",
         "time_field": "ts", "time_format": "epoch_seconds", "event_field": "evt", "request_field": "req"},
        {"id": "db", "label": "Database audit", "file": "db_audit.csv", "kind": "csv",
         "time_field": "ts_local", "time_format": "%d-%m-%Y %H:%M:%S.%f", "assumed_utc_offset_minutes": IST_MIN,
         "event_field": "action", "request_field": "request_ref"},
        {"id": "edge", "label": "Edge agent", "file": "edge_agent.json", "kind": "json",
         "time_field": "time", "time_format": "iso8601", "event_field": "kind", "request_field": "req_id"},
        {"id": "vpn", "label": "VPN gateway", "file": "vpn_gateway.csv", "kind": "csv",
         "time_field": "epoch_ms", "time_format": "epoch_millis", "event_field": "event", "request_field": None}]}
    rules = {"default_max_latency_ms": 1500,
             "note": "max latency is an INVESTIGATOR ASSUMPTION per causal hop, not a discovered fact",
             "hops": [
                 {"name": "HOP1", "from": ["web", "REQUEST_RECEIVED"], "to": ["app", "REQUEST_HANDLED"], "bounded": True},
                 {"name": "HOP2", "from": ["app", "REQUEST_HANDLED"], "to": ["db", "QUERY_COMPLETED"], "bounded": True},
                 {"name": "HOP3", "from": ["db", "QUERY_COMPLETED"], "to": ["web", "RESPONSE_SENT"], "bounded": True},
                 {"name": "HOP4", "from": ["app", "REQUEST_HANDLED"], "to": ["edge", "PUSH_RECEIVED"], "bounded": False}]}
    json.dump(manifest, open(os.path.join(DATA, "manifest.json"), "w"), indent=1)
    json.dump(rules, open(os.path.join(DATA, "rules.json"), "w"), indent=1)
    json.dump(dict(true_offset_ms=TRUE_OFFSET, app_step=dict(at_true_ms_after_base=APP_STEP_AT, jump_ms=APP_STEP),
                   base_ms=BASE_MS, planted=planted, events=truth_events),
              open(os.path.join(TRUTH, "generator_truth.json"), "w"), indent=1)
    print("generated", sum(len(v) for v in rows.values()), "records;", "planted:", planted)


if __name__ == "__main__":
    main()
