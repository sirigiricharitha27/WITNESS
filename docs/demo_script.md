# WITNESS — 4-Minute Product Demo Script

> **Tagline:** *"Don't show me the timeline. Show me what survives clock doubt."*

## Minute 0:00 – 0:45 | The Problem & Overview
1. Open **Overview** (`http://127.0.0.1:5000`).
2. Point out the 5 independent log sources (ISO 8601 UTC, Unix epoch seconds, DD-MM-YYYY IST, epoch millis) and the red **NEGATIVE CYCLE** alert right away.
3. Explain: *"Most timeline tools blindly sort timestamps. WITNESS immediately tells us the full evidence set is mathematically inconsistent—and refuses to silently fix it."*

## Minute 0:45 – 1:45 | Conflict Diagnosis & Reversible Quarantine
1. Click **Conflict Diagnosis** in the sidebar.
2. Show the negative cycle edges and single-record fix candidate (`db:8`, a +4 minute typo).
3. Quarantine `db:8` — WITNESS immediately exposes a *second* anomaly: a clock step between `REQ-110` and `REQ-111`.
4. Click **Quarantine post-step app segment (app:12–14)**. The solver turns **FEASIBLE** while keeping all original records intact and logged in the Quarantine Audit Log.

## Minute 1:45 – 2:45 | Timeline, Claim Inspector & Joint Sliders
1. Open **Event Timeline**: toggle between **Raw Observed** and **Uncertainty Bands**.
2. Open **Claim Inspector**: click **Naive Order Wrong (Settled)** (`web:13` vs `app:5`) to show naive sorting gets the order backwards, while WITNESS proves `app:5 < web:13` with the exact shortest-path constraint chain.
3. Click **Disconnected Source (Undecidable)** (`vpn:1` vs `web:6`) to show why unanchored sources are honestly marked `UNDECIDABLE`.
4. Open **Offset Intervals**: drag the **Max Latency** slider (e.g., `0.3s` triggers a contradiction; `15s` widens intervals and turns Settled claims into Contested). Pin `app` to show joint propagation narrowing `db`.

## Minute 2:45 – 4:00 | Investigation Replay, Integrity & Scorecard
1. Open **Investigation Replay** and step through the 8 live engine stages.
2. Open **SHA-256 Integrity** and click **Re-Verify All Files Now**.
3. Finish on **Scenario Scorecard**: show **11/11 exact match** against the independent SciPy LP ground truth, while naive timestamp sorting fails on **5/11** claims.
