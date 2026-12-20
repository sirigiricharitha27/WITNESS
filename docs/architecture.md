# WITNESS — Technical Architecture

## 1. Core Model: Evidence-Constrained Temporal Reasoning

Every log source $s$ is modeled as an independent witness with an unknown constant clock offset $o_s$:

$$T_{\text{observed}} = T_{\text{true}} + o_s \quad \Longleftrightarrow \quad T_{\text{true}} = T_{\text{observed}} - o_s$$

One reference source (`web`) is pinned to $o_{\text{web}} = 0$.

### Difference Constraints
For a causal anchor from event $f$ (source $u$) to event $t$ (source $v$) with observed difference $d = t_{\text{obs}} - f_{\text{obs}}$:
- **Causal order** ($T_{\text{true}}(t) \ge T_{\text{true}}(f)$): $o_v - o_u \le d$
- **Bounded latency assumption** ($T_{\text{true}}(t) - T_{\text{true}}(f) \le L$): $o_u - o_v \le L - d$

### Solver & Conflict Diagnosis
- **Floyd–Warshall** computes all-pairs shortest paths over the source graph to derive tight relative offset bounds $L \le o_B - o_A \le U$.
- **Bellman–Ford** extracts the exact negative cycle whenever $D[i][i] < 0$.
- **Diagnosis** checks single-record quarantine fixes (e.g., typo `db:8`) and chronological request splits for clock steps (e.g., `REQ-110` to `REQ-111`).

### Event-Order Classification
For events $A$ (source $u$) and $B$ (source $v$), let $d = t_B - t_A$. The feasible range of $T_B - T_A = d - (o_v - o_u)$ is $[d - U, d - L]$:
- **SETTLED**: $d - U > 0$ ($A < B$) or $d - L < 0$ ($B < A$)
- **SIMULTANEOUS**: $d - U = 0$ and $d - L = 0$
- **BOUNDARY**: $d - U = 0$ ($A \le B$) or $d - L = 0$ ($B \le A$)
- **CONTESTED**: $d - U < 0 < d - L$ (both orders possible)
- **UNDECIDABLE**: No connecting constraint path ($L = -\infty, U = +\infty$)

## 2. Backend & Frontend Architecture
- **Engine (`engine/witness_engine.py`)**: Pure Python ingestion, anchor discovery, Floyd–Warshall solver, Bellman–Ford cycle extractor, classifier, and diagnosis.
- **API (`api/app.py`)**: Stateless Flask JSON API (`/api/case`, `/api/analyze`, `/api/classify`, `/api/pin`, `/api/integrity/verify`, `/api/scorecard`, `/api/replay`).
- **Frontend (`templates/index.html`, `static/styles.css`, `static/app.js`)**: Dedicated multi-view forensic workstation with persistent collapsible sidebar, warm graphite and plum theme, interactive SVG timeline, joint offset sliders, reproducible claim inspector, and 8-stage live Investigation Replay.
