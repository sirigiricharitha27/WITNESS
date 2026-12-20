# WITNESS — Evidence-Constrained Forensic Timeline Platform

> **Don't show me the timeline. Show me what survives clock doubt.**

**Digital Crime Timeline Reconstruction · FOR02**

WITNESS imports multi-source logs with heterogeneous timestamp formats and unknown clock offsets, discovers shared request anchors, builds a difference-constraint graph, solves feasible clock-offset intervals via Floyd–Warshall, and classifies every event-order claim as **SETTLED**, **BOUNDARY**, **CONTESTED**, **SIMULTANEOUS**, or **UNDECIDABLE**.

All bundled records are fictional synthetic data. WITNESS is an investigative reasoning platform—it does not claim legal admissibility or prove the origin/authenticity of files.

---

## Dedicated Multi-View Workspaces

1. **Overview** — Executive solver status, KPI cards, and quick-launch navigation (no stacked homepage).
2. **Evidence Sources** — Per-source witness cards (format, timezone, record/anchor counts, offset interval, SHA-256 digest, distrust toggle) + rejected malformed records table.
3. **Event Timeline** — Multi-lane SVG timeline with **Uncertainty Bands** vs. **Raw Observed** toggle, zoom, source/text filtering, and click-two-events claim comparison.
4. **Offset Intervals & Joint Sliders** — Investigator-supplied maximum latency slider, per-source joint offset pinning (`POST /api/pin`), and active difference-constraint graph edges.
5. **Conflict Diagnosis & Quarantine** — Bellman–Ford negative-cycle extraction, single-record fix suggestions, clock-step boundary detection, reversible quarantine, and session audit log.
6. **Claim Inspector** — Auditable mathematical proof panel (original raw records, normalized UTC, observed gap $d$, offset interval $[L, U]$, feasible true gap, shortest-path constraint chain).
7. **SHA-256 Integrity** — Live file re-hashing against startup snapshots (`GET /api/integrity/verify`).
8. **Investigation Replay** — Live 8-stage reconstruction playback (`GET /api/replay`) with auto-play and one-click stage loading.
9. **Scenario Scorecard** — Live validation against the independent SciPy LP ground-truth answer sheet (`GET /api/scorecard`).

---

## Quick Start (Windows PowerShell)

1. Install **Python 3.10+**. (Python 3.11 is recommended.)
2. Extract this ZIP archive and open **PowerShell** inside the `witness_core` folder:

```powershell
py -3 -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python api/app.py
```

3. Open **http://127.0.0.1:5000** in your browser.

*(Alternatively, simply double-click `run_witness.bat`.)*

## Quick Start (macOS / Linux)

```bash
chmod +x run_witness.sh
./run_witness.sh
```

## Run Automated Tests

```powershell
python -m pip install -r dev-requirements.txt
python -m unittest discover -s tests -v
```

- `tests/test_engine.py`: 19 tests validating ingestion, Floyd–Warshall bounds, negative cycles, latency monotonicity, joint sliders, and 100% agreement with an independent SciPy LP solver across >1,500 event pairs.
- `tests/test_api.py`: HTTP API tests covering `/api/case`, `/api/analyze`, `/api/classify`, `/api/pin`, `/api/integrity/verify`, `/api/scorecard`, and `/api/replay`.

## Deployment (Render / Railway)

- **Build command:** `pip install -r requirements.txt`
- **Start command:** `gunicorn wsgi:app --bind 0.0.0.0:$PORT --workers 2 --timeout 60`

## Included Documentation & Presentation

- `docs/WITNESS_Project_Deck.pptx` — 7-slide project presentation deck.
- `docs/architecture.md` — Mathematical model and system architecture.
- `docs/demo_script.md` — 4-minute judge demonstration walkthrough.
