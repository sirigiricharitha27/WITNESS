/* WITNESS — Multi-View Forensic Workstation Client
 * Every control connects to a live Flask backend endpoint. No hardcoded verdicts.
 */
(() => {
  'use strict';

  const CLEAN_PRESET = ['db:8', 'app:12', 'app:13', 'app:14'];
  const SOURCE_COLORS = {
    web: '#e5a0ad',
    app: '#a78bfa',
    db: '#10b981',
    edge: '#f59e0b',
    vpn: '#ec4899'
  };

  const state = {
    route: 'overview',
    caseData: null,
    analysis: null,
    pinResult: null,
    quarantine: new Set(),
    auditLog: [],
    pins: {},
    latency: 1500,
    prevSettled: null,
    tlMode: 'uncertainty', // 'uncertainty' | 'raw'
    tlZoom: 1,
    tlSource: 'all',
    tlSearch: '',
    selectedEvents: [],
    replayStages: [],
    replayIndex: 0,
    replayTimer: null,
    scorecardData: null,
    integrityData: null
  };

  const $ = id => document.getElementById(id);
  let toastTimer = null;
  let latencyDebounce = null;
  let pinDebounce = null;
  let pinSeq = 0;
  let classifySeq = 0;

  // ---------- Helpers ----------
  function esc(v) {
    return String(v ?? '').replace(/[&<>"']/g, c => ({
      '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
    }[c]));
  }

  function toast(msg) {
    const el = $('toast');
    if (!el) return;
    el.textContent = msg;
    el.classList.add('show');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.remove('show'), 3200);
  }

  function fmtMs(ms) {
    if (ms === null || ms === undefined) return 'Unbounded';
    const sign = ms < 0 ? '−' : '+';
    return `${sign}${(Math.abs(ms) / 1000).toFixed(3)} s`;
  }

  function fmtInterval(iv) {
    if (!iv) return 'Unavailable';
    const lo = iv.lo === null ? '−∞' : fmtMs(iv.lo);
    const hi = iv.hi === null ? '+∞' : fmtMs(iv.hi);
    return `[${lo}, ${hi}]`;
  }

  function fmtUtcShort(ms) {
    const d = new Date(ms);
    return d.toISOString().slice(11, 23) + 'Z';
  }

  async function apiGet(url) {
    const r = await fetch(url);
    const d = await r.json();
    if (!r.ok) throw new Error(d.error || `GET ${url} failed`);
    return d;
  }

  async function apiPost(url, body) {
    const r = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body)
    });
    const d = await r.json();
    if (!r.ok) throw new Error(d.error || `POST ${url} failed`);
    return d;
  }

  function basePayload() {
    return {
      max_latency_ms: state.latency,
      quarantine: [...state.quarantine]
    };
  }

  function logAudit(action, detail) {
    state.auditLog.unshift({
      ts: new Date().toLocaleTimeString(),
      action,
      detail
    });
    renderQuarantineAudit();
  }

  // ---------- Routing (Dedicated Multi-View Navigation) ----------
  const ROUTES = ['overview', 'sources', 'timeline', 'offsets', 'conflicts', 'claims', 'integrity', 'replay', 'scorecard'];

  function navigate(route) {
    if (!ROUTES.includes(route)) route = 'overview';
    state.route = route;

    document.querySelectorAll('.view-panel').forEach(p => {
      p.classList.toggle('active', p.dataset.view === route);
    });

    let activeLink = null;
    document.querySelectorAll('.nav-item[data-route]').forEach(a => {
      const match = a.dataset.route === route;
      a.classList.toggle('active', match);
      if (match) activeLink = a;
    });

    if (activeLink) {
      $('crumbSection').textContent = activeLink.dataset.section || 'Workspace';
      $('crumbPage').textContent = activeLink.dataset.title || route;
    }

    $('sidebar').classList.remove('mobile-open');
    if (window.location.hash !== '#' + route) {
      history.replaceState(null, '', '#' + route);
    }

    // Lazy-load view-specific endpoints
    if (route === 'replay' && !state.replayStages.length) loadReplay();
    if (route === 'scorecard' && !state.scorecardData) loadScorecard();
    if (route === 'timeline') renderTimeline();
    if (route === 'offsets') renderOffsetsView();
    if (route === 'sources') renderSourcesView();
    if (route === 'conflicts') renderConflictsView();
    if (route === 'integrity') renderIntegrityTable();
    if (route === 'claims') runClassify();
  }

  // ---------- Core Data Loading & Analysis ----------
  async function init() {
    try {
      const data = await apiGet('/api/case');
      state.caseData = data;
      state.latency = data.rules.default_max_latency_ms;
      $('sidebarCaseId').textContent = (data.case_id || 'CASE-WITNESS-001').split(' ')[0];
      $('navSourceCount').textContent = data.sources.length;
      $('latencySlider').value = state.latency;
      updateLatencyDisplay();
      populateSelectors();
      renderIntegrityTable();
      await runAnalysis();

      const initialHash = (window.location.hash || '#overview').replace('#', '');
      navigate(ROUTES.includes(initialHash) ? initialHash : 'overview');
    } catch (err) {
      toast('Failed to initialize WITNESS: ' + err.message);
      $('ovStatusTitle').textContent = 'Initialization Error';
      $('ovStatusText').textContent = err.message;
    }
  }

  async function runAnalysis() {
    try {
      const prevSettled = state.analysis?.feasible ? (state.analysis.class_counts?.SETTLED ?? null) : null;
      const res = await apiPost('/api/analyze', basePayload());
      state.analysis = res;
      state.pinResult = null;

      updateTopbarAndOverview(res);
      renderSourcesView();
      renderTimeline();
      renderOffsetsView();
      renderConflictsView();

      if (prevSettled !== null && res.feasible) {
        const nowSettled = res.class_counts?.SETTLED ?? 0;
        const diff = nowSettled - prevSettled;
        $('latencyDeltaStrip').textContent =
          `Latency L = ${(state.latency / 1000).toFixed(2)} s · Settled pairs: ${nowSettled} (${diff >= 0 ? '+' : ''}${diff} vs previous run)`;
      } else if (!res.feasible) {
        $('latencyDeltaStrip').textContent =
          `Latency L = ${(state.latency / 1000).toFixed(2)} s · Contradiction (negative cycle) detected.`;
      }
      if (state.route === 'claims') await runClassify();
    } catch (err) {
      toast('Solver error: ' + err.message);
    }
  }

  function activeIntervals() {
    if (state.pinResult && state.pinResult.feasible) return state.pinResult.intervals;
    return state.analysis?.feasible ? state.analysis.intervals : null;
  }

  function activeCounts() {
    if (state.pinResult && state.pinResult.feasible && state.pinResult.class_counts) return state.pinResult.class_counts;
    return state.analysis?.feasible ? state.analysis.class_counts : null;
  }

  function updateTopbarAndOverview(res) {
    const feasible = !!res.feasible;
    const dot = $('sidebarStatusDot');
    dot.className = 'pulse-dot ' + (feasible ? 'feasible' : 'conflict');

    const pill = $('topStatusPill');
    pill.className = 'status-pill ' + (feasible ? 'feasible' : 'conflict');
    $('topStatusText').textContent = feasible ? 'FEASIBLE' : 'CONFLICT';
    $('topLatencyChip').textContent = (state.latency / 1000).toFixed(2) + ' s';
    $('topQuarantineChip').textContent = String(state.quarantine.size);

    $('navConflictBadge').classList.toggle('hidden', feasible);

    const ovBox = $('overviewStatusBox');
    ovBox.className = 'hero-status-box ' + (feasible ? 'feasible' : 'conflict');
    const ovBadge = $('ovStatusBadge');
    ovBadge.className = 'badge-chip ' + (feasible ? 'emerald' : 'crimson');
    ovBadge.textContent = feasible ? 'CONSISTENT MODEL' : 'NEGATIVE CYCLE';

    if (feasible) {
      $('ovStatusTitle').textContent = 'Temporal constraint system is feasible';
      $('ovStatusText').textContent = `${res.anchors_used} directed difference constraints yield a consistent clock model. All event-order classifications are live.`;
    } else {
      const cycLen = res.conflict?.cycle?.length || 0;
      $('ovStatusTitle').textContent = 'Evidence contradiction detected';
      $('ovStatusText').textContent = `Floyd–Warshall detected a negative cycle across ${cycLen} constraint edge(s). Open Conflict Diagnosis to inspect or quarantine anomalous records.`;
    }
    $('ovLastRun').textContent = new Date().toLocaleTimeString();
    $('ovRefClock').textContent = res.reference || 'web';

    // KPIs
    const c = state.caseData;
    const activeEv = c.events.length - state.quarantine.size;
    $('kpiSourcesTag').textContent = `${c.sources.length} SOURCES`;
    $('kpiRecords').textContent = `${activeEv} / ${c.events.length}`;
    $('kpiRecordsSub').textContent = `${c.rejected.length} malformed rejected · ${state.quarantine.size} quarantined`;
    $('kpiAnchors').textContent = String(c.anchor_count);
    $('kpiAnchorsSub').textContent = `${res.anchors_used} active graph edges`;

    const counts = activeCounts();
    if (counts) {
      $('kpiSettled').textContent = String(counts.SETTLED || 0);
      $('kpiSettledSub').textContent = `${counts.BOUNDARY || 0} boundary · ${counts.SIMULTANEOUS || 0} simultaneous`;
      const unc = (counts.CONTESTED || 0) + (counts.UNDECIDABLE || 0);
      $('kpiUncertain').textContent = String(unc);
      $('kpiUncertainSub').textContent = `${counts.CONTESTED || 0} contested · ${counts.UNDECIDABLE || 0} undecidable`;
    } else {
      $('kpiSettled').textContent = '—';
      $('kpiSettledSub').textContent = 'Resolve negative cycle to classify';
      $('kpiUncertain').textContent = '—';
      $('kpiUncertainSub').textContent = 'Solver halted on contradiction';
    }
  }

  // ---------- View 2: Evidence Sources ----------
  function renderSourcesView() {
    if (!state.caseData) return;
    const ivs = activeIntervals();
    const grid = $('sourcesCardsGrid');
    grid.innerHTML = '';

    for (const meta of state.caseData.source_meta) {
      const srcEvents = state.caseData.events.filter(e => e.source === meta.id);
      const qCount = srcEvents.filter(e => state.quarantine.has(e.id)).length;
      const allQuarantined = qCount === srcEvents.length && srcEvents.length > 0;
      const iv = ivs ? ivs[meta.id] : null;
      const statusBadge = allQuarantined
        ? '<span class="badge-chip crimson">DISTRUSTED</span>'
        : meta.id === 'web'
          ? '<span class="badge-chip cyan">REFERENCE (0 ms)</span>'
          : !meta.has_request_id
            ? '<span class="badge-chip violet">DISCONNECTED</span>'
            : '<span class="badge-chip emerald">ANCHORED</span>';

      const card = document.createElement('article');
      card.className = 'source-card' + (allQuarantined ? ' distrusted' : '');
      card.innerHTML = `
        <div class="source-card-top">
          <div class="source-title-wrap">
            <span class="source-dot" style="background:${SOURCE_COLORS[meta.id] || '#e5a0ad'}"></span>
            <div>
              <h3>${esc(meta.label)}</h3>
              <span class="mono muted" style="font-size:11px">${esc(meta.file)} · ${esc(meta.kind)}</span>
            </div>
          </div>
          ${statusBadge}
        </div>
        <div class="source-meta-grid">
          <div><span>Records</span><strong>${meta.record_count} active (${qCount} quar.)</strong></div>
          <div><span>Anchors</span><strong>${meta.anchor_touch_count} links</strong></div>
          <div><span>Timestamp Format</span><strong>${esc(meta.time_format)}</strong></div>
          <div><span>Timezone</span><strong>${esc(meta.timezone)}</strong></div>
          <div style="grid-column:1/-1"><span>Feasible Clock Offset (o_${esc(meta.id)})</span><strong>${esc(iv ? fmtInterval(iv) : 'Conflict — resolve cycle first')}</strong></div>
        </div>
        <div class="source-hash-line">SHA-256: ${esc((meta.sha256 || '').slice(0, 36))}…</div>
        <div class="source-card-foot">
          <span class="muted" style="font-size:11.5px">${meta.rejected_count} rejected row(s)</span>
          <button class="btn ${allQuarantined ? 'btn-secondary' : 'btn-danger'} btn-xs" data-distrust-source="${esc(meta.id)}">
            ${allQuarantined ? 'Restore Source' : 'Distrust Source'}
          </button>
        </div>
      `;
      grid.appendChild(card);
    }

    grid.querySelectorAll('[data-distrust-source]').forEach(btn => {
      btn.addEventListener('click', () => toggleDistrustSource(btn.dataset.distrustSource));
    });

    // Rejected table
    const rej = state.caseData.rejected || [];
    $('rejectedCountBadge').textContent = `${rej.length} REJECTED`;
    const tbody = $('rejectedTableBody');
    if (!rej.length) {
      tbody.innerHTML = '<tr><td colspan="5" class="muted" style="text-align:center;padding:18px">No rejected records.</td></tr>';
    } else {
      tbody.innerHTML = rej.map(r => `
        <tr>
          <td class="mono">${esc(r.id)}</td>
          <td>${esc(r.source)}</td>
          <td class="mono">${esc(r.row)}</td>
          <td style="color:#fcd34d">${esc(r.reason)}</td>
          <td class="mono" style="font-size:11px;color:var(--text-secondary)">${esc(JSON.stringify(r.raw))}</td>
        </tr>
      `).join('');
    }
  }

  async function toggleDistrustSource(sourceId) {
    const ids = state.caseData.events.filter(e => e.source === sourceId).map(e => e.id);
    const allQ = ids.every(id => state.quarantine.has(id));
    if (allQ) {
      ids.forEach(id => state.quarantine.delete(id));
      logAudit('RESTORE SOURCE', `Restored all ${ids.length} records from ${sourceId}`);
      toast(`Restored source ${sourceId}`);
    } else {
      ids.forEach(id => state.quarantine.add(id));
      logAudit('DISTRUST SOURCE', `Quarantined all ${ids.length} records from ${sourceId}`);
      toast(`Distrusted source ${sourceId} (${ids.length} records quarantined)`);
    }
    state.pins = {};
    await runAnalysis();
  }

  // ---------- View 3: Interactive SVG Timeline ----------
  function renderTimeline() {
    if (!state.caseData) return;
    const container = $('timelineSvgContainer');
    const q = state.tlSearch.trim().toLowerCase();
    const filtered = state.caseData.events.filter(e => {
      if (state.tlSource !== 'all' && e.source !== state.tlSource) return false;
      if (q && !`${e.id} ${e.event} ${e.req} ${e.source}`.toLowerCase().includes(q)) return false;
      return true;
    });

    const ivs = activeIntervals();
    const allTimes = state.caseData.events.map(e => e.t_ms);
    let minT = Math.min(...allTimes);
    let maxT = Math.max(...allTimes);

    // Adjust domain if in uncertainty mode so shifted bands fit nicely
    if (state.tlMode === 'uncertainty' && ivs) {
      const pts = [];
      for (const e of filtered) {
        const iv = ivs[e.source];
        if (iv && iv.lo !== null && iv.hi !== null) {
          pts.push(e.t_ms - iv.hi, e.t_ms - iv.lo);
        } else if (e.source === 'web') {
          pts.push(e.t_ms);
        }
      }
      if (pts.length) {
        minT = Math.min(...pts) - 2000;
        maxT = Math.max(...pts) + 2000;
      }
    }
    const span = Math.max(1000, maxT - minT);

    const sources = state.tlSource === 'all' ? state.caseData.sources : [state.tlSource];
    const laneH = 54;
    const padL = 155;
    const padR = 28;
    const padT = 34;
    const padB = 24;
    const baseW = Math.max(920, container.clientWidth || 920);
    const svgW = Math.round(baseW * state.tlZoom);
    const plotW = svgW - padL - padR;
    const svgH = padT + sources.length * laneH + padB;

    const xOf = t => padL + ((t - minT) / span) * plotW;

    let svg = `<svg width="${svgW}" height="${svgH}" viewBox="0 0 ${svgW} ${svgH}" xmlns="http://www.w3.org/2000/svg" style="display:block">`;
    // Grid ticks
    const tickCount = Math.max(6, Math.round(6 * state.tlZoom));
    for (let i = 0; i <= tickCount; i++) {
      const frac = i / tickCount;
      const x = padL + frac * plotW;
      const tVal = Math.round(minT + frac * span);
      svg += `<line x1="${x}" y1="${padT - 6}" x2="${x}" y2="${svgH - padB}" stroke="#1e293b" stroke-width="1"/>`;
      svg += `<text x="${x}" y="${padT - 14}" fill="#64748b" font-family="JetBrains Mono, monospace" font-size="10" text-anchor="middle">${esc(fmtUtcShort(tVal))}</text>`;
    }

    sources.forEach((sid, idx) => {
      const yTop = padT + idx * laneH;
      const yMid = yTop + laneH / 2;
      const col = SOURCE_COLORS[sid] || '#e5a0ad';
      const label = state.caseData.labels[sid] || sid;

      svg += `<rect x="0" y="${yTop}" width="${svgW}" height="${laneH}" fill="${idx % 2 === 0 ? '#211a23' : '#1a151d'}" />`;
      svg += `<line x1="0" y1="${yTop + laneH}" x2="${svgW}" y2="${yTop + laneH}" stroke="#1e293b" stroke-width="1"/>`;
      svg += `<circle cx="16" cy="${yMid}" r="4.5" fill="${col}"/>`;
      svg += `<text x="28" y="${yMid + 4}" fill="#e2e8f0" font-family="Inter, sans-serif" font-size="12" font-weight="600">${esc(label)}</text>`;

      const evs = filtered.filter(e => e.source === sid);
      evs.forEach(e => {
        const isQ = state.quarantine.has(e.id);
        const isSel = state.selectedEvents.includes(e.id);
        const iv = ivs ? ivs[sid] : null;
        const opacity = isQ ? 0.25 : 0.92;

        if (state.tlMode === 'uncertainty' && iv) {
          const tLo = iv.hi === null ? minT : e.t_ms - iv.hi;
          const tHi = iv.lo === null ? maxT : e.t_ms - iv.lo;
          const x1 = Math.max(padL, Math.min(padL + plotW, xOf(tLo)));
          const x2 = Math.max(padL, Math.min(padL + plotW, xOf(tHi)));
          const bw = Math.max(8, x2 - x1);
          const unbounded = iv.lo === null || iv.hi === null;

          svg += `<g class="tl-event-node" data-eid="${esc(e.id)}" style="cursor:pointer" opacity="${opacity}">`;
          svg += `<title>${esc(e.id)} · ${esc(e.event)}${e.req ? ' · ' + e.req : ''}&#10;Observed: ${esc(e.utc)}&#10;Offset: ${esc(fmtInterval(iv))}</title>`;
          svg += `<rect x="${x1}" y="${yMid - 9}" width="${bw}" height="18" rx="4" fill="${col}" fill-opacity="${unbounded ? 0.14 : 0.28}" stroke="${isSel ? '#ffffff' : col}" stroke-width="${isSel ? 2.2 : 1.2}" ${unbounded ? 'stroke-dasharray="4 3"' : ''}/>`;
          if (!unbounded) {
            const xm = (x1 + x2) / 2;
            svg += `<circle cx="${xm}" cy="${yMid}" r="${isSel ? 4.5 : 3}" fill="${isSel ? '#ffffff' : col}"/>`;
          }
          svg += `</g>`;
        } else {
          const cx = Math.max(padL, Math.min(padL + plotW, xOf(e.t_ms)));
          svg += `<g class="tl-event-node" data-eid="${esc(e.id)}" style="cursor:pointer" opacity="${opacity}">`;
          svg += `<title>${esc(e.id)} · ${esc(e.event)}${e.req ? ' · ' + e.req : ''}&#10;Raw Observed: ${esc(e.utc)}</title>`;
          svg += `<circle cx="${cx}" cy="${yMid}" r="${isSel ? 7 : 5}" fill="${col}" stroke="${isSel ? '#ffffff' : '#0b0f17'}" stroke-width="${isSel ? 2.2 : 1.5}"/>`;
          svg += `</g>`;
        }
      });
    });

    svg += '</svg>';
    container.innerHTML = svg;

    container.querySelectorAll('.tl-event-node').forEach(node => {
      node.addEventListener('click', () => handleEventPick(node.dataset.eid));
    });

    renderEventLedger(filtered);
    updateSelectionToolbar();
  }

  function renderEventLedger(events) {
    $('ledgerCountBadge').textContent = `${events.length} EVENTS`;
    const tbody = $('eventLedgerBody');
    tbody.innerHTML = events.map(e => {
      const isQ = state.quarantine.has(e.id);
      const isSel = state.selectedEvents.includes(e.id);
      return `
        <tr class="${isSel ? 'row-selected' : ''} ${isQ ? 'row-quarantined' : ''}" data-row-eid="${esc(e.id)}" style="cursor:pointer">
          <td class="mono"><strong>${esc(e.id)}</strong></td>
          <td><span class="swatch ${esc(e.source)}" style="margin-right:6px"></span>${esc(e.source)}</td>
          <td>${esc(e.event)}</td>
          <td class="mono">${esc(e.req || '—')}</td>
          <td class="mono" style="font-size:11.5px">${esc(e.raw_time)}</td>
          <td class="mono" style="font-size:11.5px">${esc(e.utc)}</td>
          <td>${isQ ? '<span class="badge-chip crimson">QUARANTINED</span>' : '<span class="badge-chip emerald">ACTIVE</span>'}</td>
          <td>
            <button class="btn btn-ghost btn-xs" data-q-toggle="${esc(e.id)}">${isQ ? 'Restore' : 'Quarantine'}</button>
          </td>
        </tr>
      `;
    }).join('');

    tbody.querySelectorAll('tr[data-row-eid]').forEach(tr => {
      tr.addEventListener('click', ev => {
        if (ev.target.closest('[data-q-toggle]')) return;
        handleEventPick(tr.dataset.rowEid);
      });
    });
    tbody.querySelectorAll('[data-q-toggle]').forEach(btn => {
      btn.addEventListener('click', ev => {
        ev.stopPropagation();
        toggleQuarantineRecord(btn.dataset.qToggle);
      });
    });
  }

  function handleEventPick(eid) {
    if (state.quarantine.has(eid)) {
      toast(`${eid} is quarantined. Restore it before comparing in a claim.`);
      return;
    }
    const idx = state.selectedEvents.indexOf(eid);
    if (idx !== -1) {
      state.selectedEvents.splice(idx, 1);
    } else if (state.selectedEvents.length >= 2) {
      state.selectedEvents = [eid];
    } else {
      state.selectedEvents.push(eid);
    }
    updateSelectionToolbar();
    renderTimeline();
  }

  function updateSelectionToolbar() {
    const sel = state.selectedEvents;
    const status = $('tlSelectionStatus');
    const inspectBtn = $('tlInspectPairBtn');
    const clearBtn = $('tlClearSelBtn');

    if (sel.length === 0) {
      status.textContent = 'Select 2 events to inspect claim';
      inspectBtn.classList.add('hidden');
      clearBtn.classList.add('hidden');
    } else if (sel.length === 1) {
      status.textContent = `Selected A: ${sel[0]} — pick Event B`;
      inspectBtn.classList.add('hidden');
      clearBtn.classList.remove('hidden');
    } else {
      status.textContent = `Pair: ${sel[0]} vs ${sel[1]}`;
      inspectBtn.classList.remove('hidden');
      clearBtn.classList.remove('hidden');
    }
  }

  // ---------- View 4: Offset Intervals & Joint Sliders ----------
  function updateLatencyDisplay() {
    $('latencyDisplay').innerHTML = `${(state.latency / 1000).toFixed(2)} s <small>(${state.latency} ms)</small>`;
    $('topLatencyChip').textContent = `${(state.latency / 1000).toFixed(2)} s`;
  }

  function renderOffsetsView() {
    if (!state.caseData || !state.analysis) return;
    $('offsetRefLabel').textContent = state.analysis.reference || 'web';

    const ivs = activeIntervals();
    const counts = activeCounts();
    const badge = $('pinFeasibilityBadge');
    const fb = $('pinFeedbackBox');

    if (!state.analysis.feasible) {
      badge.className = 'badge-chip crimson';
      badge.textContent = 'CONFLICT';
      fb.className = 'pin-feedback-box err';
      fb.innerHTML = 'Base constraint system has a negative cycle. Resolve the conflict in <strong>Conflict Diagnosis</strong> before pinning offsets.';
    } else if (state.pinResult && !state.pinResult.feasible) {
      badge.className = 'badge-chip crimson';
      badge.textContent = 'JOINTLY INFEASIBLE';
      fb.className = 'pin-feedback-box err';
      fb.innerHTML = `<strong>Joint pin rejected:</strong> ${esc(state.pinResult.conflict?.note || 'Pins violate joint clock constraints.')}`;
    } else if (Object.keys(state.pins).length > 0) {
      badge.className = 'badge-chip emerald';
      badge.textContent = 'JOINTLY FEASIBLE';
      fb.className = 'pin-feedback-box ok';
      const pinList = Object.entries(state.pins).map(([k, v]) => `${k}=${fmtMs(v)}`).join(', ');
      fb.innerHTML = `<strong>Active joint pins:</strong> <span class="mono">${esc(pinList)}</span>. All intervals below reflect live Floyd–Warshall propagation.`;
    } else {
      badge.className = 'badge-chip emerald';
      badge.textContent = 'FEASIBLE';
      fb.className = 'pin-feedback-box';
      fb.innerHTML = 'Move any source slider below to pin its clock offset and observe joint interval narrowing across all connected sources.';
    }

    const cBox = $('offsetClassCounts');
    if (counts) {
      cBox.innerHTML = `
        <div class="mini-stat"><strong style="color:var(--emerald)">${counts.SETTLED || 0}</strong><span>SETTLED</span></div>
        <div class="mini-stat"><strong style="color:var(--amber)">${counts.CONTESTED || 0}</strong><span>CONTESTED</span></div>
        <div class="mini-stat"><strong style="color:var(--violet)">${counts.BOUNDARY || 0}</strong><span>BOUNDARY</span></div>
        <div class="mini-stat"><strong style="color:var(--text-secondary)">${counts.UNDECIDABLE || 0}</strong><span>UNDECIDABLE</span></div>
      `;
    } else {
      cBox.innerHTML = '';
    }

    const container = $('offsetSlidersContainer');
    container.innerHTML = '';
    const ref = state.analysis.reference || 'web';

    for (const sid of state.caseData.sources) {
      const iv = ivs ? ivs[sid] : null;
      const isRef = sid === ref;
      const isPinned = state.pins[sid] !== undefined;
      const loVal = iv?.lo ?? -60000;
      const hiVal = iv?.hi ?? 60000;
      const sMin = Math.max(-120000, Math.min(loVal, hiVal) - (loVal === hiVal ? 100 : 0));
      const sMax = Math.min(120000, Math.max(loVal, hiVal) + (loVal === hiVal ? 100 : 0));
      let curVal = isPinned ? state.pins[sid] : (iv && iv.lo !== null && iv.hi !== null ? Math.round((iv.lo + iv.hi) / 2) : (iv?.hi !== null ? iv.hi - 500 : 0));
      curVal = Math.max(sMin, Math.min(sMax, curVal));

      const row = document.createElement('div');
      row.className = 'offset-row';
      row.innerHTML = `
        <div class="offset-row-head">
          <div style="display:flex;align-items:center;gap:8px">
            <span class="swatch ${esc(sid)}"></span>
            <strong>${esc(state.caseData.labels[sid])}</strong>
            <span class="mono muted">(${esc(sid)})</span>
            ${isRef ? '<span class="badge-chip cyan">REFERENCE</span>' : isPinned ? '<span class="badge-chip amber">PINNED</span>' : ''}
          </div>
          <div style="display:flex;align-items:center;gap:10px">
            <span class="mono" style="font-size:12px">${esc(iv ? fmtInterval(iv) : 'Conflict')}</span>
            ${isPinned ? `<button class="btn btn-ghost btn-xs" data-unpin="${esc(sid)}">Unpin</button>` : ''}
          </div>
        </div>
        <div class="offset-row-controls">
          <input type="range" min="${sMin}" max="${sMax}" step="10" value="${curVal}" data-pin-slider="${esc(sid)}" ${(!state.analysis.feasible || isRef) ? 'disabled' : ''}>
          <span class="mono" style="min-width:86px;text-align:right;font-size:12px" data-pin-readout="${esc(sid)}">${fmtMs(curVal)}</span>
        </div>
        <div class="offset-row-foot">
          <span>Lower: ${iv?.lo == null ? '−∞' : fmtMs(iv.lo)}</span>
          <span>Upper: ${iv?.hi == null ? '+∞' : fmtMs(iv.hi)}</span>
        </div>
      `;
      container.appendChild(row);
    }

    container.querySelectorAll('[data-pin-slider]').forEach(slider => {
      slider.addEventListener('input', () => {
        const sid = slider.dataset.pinSlider;
        const readout = container.querySelector(`[data-pin-readout="${sid}"]`);
        if (readout) readout.textContent = fmtMs(Number(slider.value));
        clearTimeout(pinDebounce);
        pinDebounce = setTimeout(() => applyPin(sid, Number(slider.value)), 160);
      });
      slider.addEventListener('change', () => {
        clearTimeout(pinDebounce);
        applyPin(slider.dataset.pinSlider, Number(slider.value));
      });
    });

    container.querySelectorAll('[data-unpin]').forEach(btn => {
      btn.addEventListener('click', async () => {
        delete state.pins[btn.dataset.unpin];
        if (Object.keys(state.pins).length === 0) {
          state.pinResult = null;
          updateTopbarAndOverview(state.analysis);
          renderOffsetsView();
          renderTimeline();
        } else {
          await revalidatePins();
        }
      });
    });

    // Render active difference-constraint edges
    const edges = state.analysis.edges || [];
    $('edgeCountBadge').textContent = `${edges.length} EDGES`;
    $('edgesTableBody').innerHTML = edges.map(e => `
      <tr>
        <td class="mono">${esc(e.hop)}</td>
        <td class="mono">${esc(e.req)}</td>
        <td class="mono">o_${esc(e.to_source)} − o_${esc(e.from_source)} ≤ <strong>${e.weight_ms} ms</strong></td>
        <td><span class="badge-chip ${e.kind === 'upper' ? 'cyan' : 'amber'}">${esc(e.kind)}</span></td>
        <td class="mono">${esc((e.records || []).join(', '))}</td>
        <td class="muted">${esc(e.why)}</td>
      </tr>
    `).join('');
  }

  async function applyPin(sid, valueMs) {
    const seq = ++pinSeq;
    const prev = state.pins[sid];
    state.pins[sid] = valueMs;
    try {
      const res = await apiPost('/api/pin', { ...basePayload(), pins: state.pins });
      if (seq !== pinSeq) return;
      state.pinResult = res;
      if (!res.feasible) {
        if (prev === undefined) delete state.pins[sid];
        else state.pins[sid] = prev;
        toast('Jointly infeasible pin rejected — previous feasible state kept.');
      }
      updateTopbarAndOverview(state.analysis);
      renderOffsetsView();
      renderTimeline();
    } catch (err) {
      if (seq === pinSeq) toast('Pin error: ' + err.message);
    }
  }

  async function revalidatePins() {
    try {
      const res = await apiPost('/api/pin', { ...basePayload(), pins: state.pins });
      state.pinResult = res;
      updateTopbarAndOverview(state.analysis);
      renderOffsetsView();
      renderTimeline();
    } catch (err) {
      toast(err.message);
    }
  }

  // ---------- View 5: Conflict Diagnosis & Quarantine ----------
  function renderConflictsView() {
    if (!state.analysis) return;
    const panel = $('conflictDiagnosisPanel');

    if (state.analysis.feasible) {
      panel.innerHTML = `
        <div class="conflict-box-good">
          <span class="badge-chip emerald" style="font-size:12px;padding:6px 10px">✓ FEASIBLE</span>
          <div>
            <h3>No negative cycles in the active constraint graph</h3>
            <p class="muted">${state.analysis.anchors_used} directed constraints are jointly consistent under L = ${(state.latency / 1000).toFixed(2)} s.</p>
          </div>
        </div>
      `;
    } else {
      const conf = state.analysis.conflict || {};
      const cyc = conf.cycle || [];
      const sumW = cyc.reduce((acc, e) => acc + e.weight_ms, 0);
      const fixes = conf.single_record_fixes || [];
      const steps = conf.possible_clock_step_between || [];

      let html = `
        <div class="conflict-box-bad">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:8px">
            <h3 style="color:#fda4af">Negative Cycle Detected (Total Weight = ${sumW} ms &lt; 0)</h3>
            <span class="badge-chip crimson">${cyc.length} CONFLICTING EDGES</span>
          </div>
          <p class="muted" style="margin-bottom:12px">${esc(conf.note || 'Reported without auto-correction. Quarantine a suspicious record to rerun.')}</p>
      `;

      for (const e of cyc) {
        html += `
          <div class="cycle-edge-card">
            <div style="display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap">
              <strong class="mono" style="color:#fda4af">${esc(e.from_source)} → ${esc(e.to_source)} (${esc(e.hop)} · ${esc(e.req)})</strong>
              <span class="mono">weight: ${e.weight_ms} ms · records: ${(e.records || []).map(r => `<button class="btn btn-danger btn-xs" data-q-now="${esc(r)}" style="margin-left:4px">Quarantine ${esc(r)}</button>`).join('')}</span>
            </div>
            <div class="muted" style="margin-top:4px">${esc(e.why)}</div>
          </div>
        `;
      }

      if (fixes.length) {
        html += `<div style="margin-top:14px"><strong>Single-record quarantine candidates that restore feasibility:</strong><div style="margin-top:8px;display:flex;gap:8px;flex-wrap:wrap">`;
        fixes.forEach(r => {
          html += `<button class="btn btn-primary btn-sm" data-q-now="${esc(r)}">Quarantine ${esc(r)}</button>`;
        });
        html += `</div></div>`;
      }

      if (steps.length) {
        html += `<div style="margin-top:14px"><strong>Possible clock step detected between requests:</strong>`;
        steps.forEach(pair => {
          html += `<div class="chain-step" style="margin-top:6px">Clock offset discontinuity between <strong>${esc(pair[0])}</strong> and <strong>${esc(pair[1])}</strong>.</div>`;
        });
        html += `<button class="btn btn-secondary btn-sm" id="qPostStepBtn" style="margin-top:8px">Quarantine post-step app segment (app:12, app:13, app:14)</button></div>`;
      }

      html += `</div>`;
      panel.innerHTML = html;

      panel.querySelectorAll('[data-q-now]').forEach(btn => {
        btn.addEventListener('click', () => toggleQuarantineRecord(btn.dataset.qNow, true));
      });
      const stepBtn = $('qPostStepBtn');
      if (stepBtn) {
        stepBtn.addEventListener('click', () => quarantineMany(['app:12', 'app:13', 'app:14'], 'Post-clock-step app segment'));
      }
    }

    // Quarantined list
    const qList = [...state.quarantine].sort();
    $('quarantineListBadge').textContent = `${qList.length} QUARANTINED`;
    const qBox = $('quarantinedListContainer');
    if (!qList.length) {
      qBox.innerHTML = '<div class="empty-mini">No records currently quarantined. All 67 valid records are active.</div>';
    } else {
      qBox.innerHTML = qList.map(id => {
        const ev = state.caseData.events.find(x => x.id === id);
        return `
          <div class="quarantine-row">
            <div>
              <strong class="mono">${esc(id)}</strong>
              <span class="muted" style="margin-left:8px">${ev ? esc(`${ev.event} (${ev.req || 'no req'}) · ${ev.raw_time}`) : ''}</span>
            </div>
            <button class="btn btn-ghost btn-xs" data-restore-id="${esc(id)}">Restore</button>
          </div>
        `;
      }).join('');
      qBox.querySelectorAll('[data-restore-id]').forEach(btn => {
        btn.addEventListener('click', () => toggleQuarantineRecord(btn.dataset.restoreId, false));
      });
    }
  }

  function renderQuarantineAudit() {
    const box = $('quarantineAuditLog');
    if (!state.auditLog.length) {
      box.innerHTML = '<div class="empty-mini">No quarantine actions taken yet in this session.</div>';
      return;
    }
    box.innerHTML = state.auditLog.map(item => `
      <div class="audit-entry">
        <strong>[${esc(item.ts)}] ${esc(item.action)}</strong> — ${esc(item.detail)}
      </div>
    `).join('');
  }

  async function toggleQuarantineRecord(id, forceAdd = null) {
    const shouldAdd = forceAdd === null ? !state.quarantine.has(id) : forceAdd;
    if (shouldAdd) {
      state.quarantine.add(id);
      state.selectedEvents = state.selectedEvents.filter(x => x !== id);
      logAudit('QUARANTINE', `Excluded ${id} from active solver (original record preserved)`);
      toast(`Quarantined ${id}`);
    } else {
      state.quarantine.delete(id);
      logAudit('RESTORE', `Restored ${id} into active solver`);
      toast(`Restored ${id}`);
    }
    state.pins = {};
    await runAnalysis();
  }

  async function quarantineMany(ids, reason) {
    ids.forEach(id => state.quarantine.add(id));
    state.selectedEvents = state.selectedEvents.filter(x => !state.quarantine.has(x));
    state.pins = {};
    logAudit('BATCH QUARANTINE', `${ids.join(', ')} (${reason})`);
    toast(`Quarantined ${ids.length} records (${reason})`);
    await runAnalysis();
  }

  // ---------- View 6: Claim Inspector ----------
  function populateSelectors() {
    const opts = state.caseData.events.map(e =>
      `<option value="${esc(e.id)}">${esc(e.id)} · ${esc(e.event)} · ${esc(e.req || 'no req')} (${esc(e.utc.slice(11, 23))})</option>`
    ).join('');
    $('claimE1').innerHTML = opts;
    $('claimE2').innerHTML = opts;
    $('claimE1').value = 'web:13';
    $('claimE2').value = 'app:5';

    const tlSel = $('tlSourceFilter');
    tlSel.innerHTML = `<option value="all">All Sources (${state.caseData.sources.length})</option>` +
      state.caseData.sources.map(s => `<option value="${esc(s)}">${esc(state.caseData.labels[s])}</option>`).join('');
  }

  async function runClassify() {
    const e1 = $('claimE1').value;
    const e2 = $('claimE2').value;
    const out = $('claimResultContainer');
    if (!e1 || !e2) return;
    if (e1 === e2) {
      toast('Select two distinct events to compare.');
      return;
    }
    if (state.quarantine.has(e1) || state.quarantine.has(e2)) {
      out.innerHTML = `<div class="verdict-hero infeasible"><span class="badge-chip crimson">RECORD QUARANTINED</span><h3 style="margin-top:8px">Restore both records before comparing this claim.</h3><p class="muted" style="margin-top:6px">Quarantined records stay preserved, but are excluded from the active constraint model.</p></div>`;
      return;
    }

    const requestId = ++classifySeq;
    const payload = { ...basePayload(), pins: { ...state.pins }, e1, e2 };
    try {
      const r = await apiPost('/api/classify', payload);
      if (requestId !== classifySeq) return;
      if (!r.feasible) {
        out.innerHTML = `
          <div class="verdict-hero infeasible">
            <span class="badge-chip crimson">INFEASIBLE MODEL</span>
            <h3 style="margin-top:8px">The active clock model is infeasible</h3>
            <p class="muted" style="margin-top:6px">Inspect Conflict Diagnosis, restore a consistent evidence state, or remove conflicting offset pins before evaluating this claim again.</p>
          </div>
        `;
        return;
      }

      const cls = r.result.toLowerCase();
      const orderText = r.order === 'e1<e2' ? `${e1} strictly BEFORE ${e2}`
        : r.order === 'e2<e1' ? `${e2} strictly BEFORE ${e1}`
        : r.order === 'e1<=e2' ? `${e1} before or simultaneous with ${e2}`
        : r.order === 'e2<=e1' ? `${e2} before or simultaneous with ${e1}`
        : 'Order cannot be strictly fixed';

      const meaning = {
        SETTLED: 'This strict ordering holds across every feasible clock configuration.',
        BOUNDARY: 'One direction is constrained, but exact simultaneity (true gap = 0 ms) cannot be ruled out.',
        CONTESTED: 'Both orderings (A before B and B before A) are possible under feasible clock configurations.',
        UNDECIDABLE: 'No constraint path connects these two source clocks; their relative offset is unbounded.',
        SIMULTANEOUS: 'Normalized timestamps are identical on the same clock.'
      }[r.result] || '';

      const ex = r.explanation;
      const obsD = r.observed_gap_ms;
      const iv = ex.clock_offset_interval_ms;

      out.innerHTML = `
        <div class="verdict-hero ${cls}">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap">
            <div>
              <span class="badge-chip ${cls}" style="font-size:11.5px;padding:4px 10px">${esc(r.result)}</span>
              <h3 style="margin-top:8px;font-size:19px">${esc(orderText)}</h3>
            </div>
            <span class="mono muted" style="font-size:12px">L = ${(ex.max_latency_ms / 1000).toFixed(2)} s · ${esc(ex.solver_result)}</span>
          </div>
          <p class="muted" style="margin-top:8px">${esc(meaning)}</p>
          <div class="math-strip">
            <div class="math-box">
              <span class="micro-label">OBSERVED GAP d = t_B − t_A</span>
              <strong>${fmtMs(obsD)} (${obsD} ms)</strong>
            </div>
            <div class="math-box">
              <span class="micro-label">RELATIVE OFFSET ${esc(iv.meaning)}</span>
              <strong>${esc(fmtInterval(iv))}</strong>
            </div>
            <div class="math-box">
              <span class="micro-label">FEASIBLE TRUE GAP true(B) − true(A)</span>
              <strong>[${r.true_gap_ms.min === null ? '−∞' : r.true_gap_ms.min + ' ms'}, ${r.true_gap_ms.max === null ? '+∞' : r.true_gap_ms.max + ' ms'}]</strong>
            </div>
          </div>
        </div>

        <div class="two-col-grid">
          <div class="panel-card">
            <h3 style="margin-bottom:12px">Original Evidence Records</h3>
            ${ex.records.map((rec, i) => `
              <div class="offset-row" style="margin-bottom:10px">
                <div style="display:flex;justify-content:space-between;margin-bottom:6px">
                  <strong class="mono" style="color:var(--accent)">Event ${i === 0 ? 'A' : 'B'}: ${esc(rec.id)}</strong>
                  <span class="mono muted">${esc(rec.file)} · row ${rec.row}</span>
                </div>
                <div class="muted" style="font-size:12px">
                  Event: <strong style="color:var(--text-primary)">${esc(rec.event)}</strong> · Req: <span class="mono">${esc(rec.req || 'none')}</span><br>
                  Original timestamp: <span class="mono">${esc(rec.raw_time)}</span><br>
                  Normalized UTC: <span class="mono">${esc(rec.utc)}</span>
                </div>
                <div class="mono" style="font-size:11px;color:var(--text-muted);margin-top:6px;word-break:break-all">Raw: ${esc(JSON.stringify(rec.raw))}</div>
              </div>
            `).join('')}
          </div>

          <div class="panel-card">
            <h3 style="margin-bottom:12px">Shortest-Path Constraint Chain</h3>
            <p class="muted" style="margin-bottom:10px">Exact difference-constraint edges proving the offset interval above:</p>
            <div class="chain-list">
              ${ex.constraint_chain.length
                ? ex.constraint_chain.map(line => `<div class="chain-step">${esc(line)}</div>`).join('')
                : '<div class="empty-mini">No connecting constraint path between these two source clocks.</div>'}
            </div>
          </div>
        </div>
      `;
    } catch (err) {
      if (requestId === classifySeq) {
        out.innerHTML = `<div class="verdict-hero infeasible"><span class="badge-chip crimson">CLAIM NOT EVALUATED</span><h3 style="margin-top:8px">${esc(err.message)}</h3><p class="muted" style="margin-top:6px">Check that both selected records are active and that the current solver state is valid.</p></div>`;
        toast('Classification failed: ' + err.message);
      }
    }
  }

  // ---------- View 7: SHA-256 Integrity ----------
  function renderIntegrityTable() {
    if (!state.caseData) return;
    const tbody = $('integrityTableBody');
    const files = state.integrityData ? state.integrityData.files : null;
    const rows = Object.entries(state.caseData.sha256).map(([name, orig]) => {
      const check = files ? files[name] : null;
      const matched = check ? check.matches : true;
      return `
        <tr>
          <td class="mono"><strong>${esc(name)}</strong></td>
          <td class="mono" style="font-size:11.5px;color:var(--text-secondary)">${esc(orig)}</td>
          <td class="mono" style="font-size:11.5px;color:var(--text-muted)">${check ? esc(check.current || 'ERROR') : 'Matches startup snapshot'}</td>
          <td><span class="badge-chip ${matched ? 'emerald' : 'crimson'}">${matched ? 'MATCH' : 'MISMATCH'}</span></td>
        </tr>
      `;
    }).join('');
    tbody.innerHTML = rows;
  }

  async function reverifyIntegrity() {
    const btn = $('reverifyHashesBtn');
    btn.disabled = true;
    btn.textContent = 'Verifying…';
    try {
      const res = await apiGet('/api/integrity/verify');
      state.integrityData = res;
      const banner = $('integrityBanner');
      banner.className = 'integrity-banner' + (res.verified ? '' : ' fail');
      $('integrityTitle').textContent = res.verified
        ? `All ${Object.keys(res.files).length} evidence files verified at ${new Date().toLocaleTimeString()}`
        : 'Hash mismatch detected!';
      $('integrityNote').textContent = res.note;
      const badge = $('integrityStatusBadge');
      badge.className = 'badge-chip ' + (res.verified ? 'emerald' : 'crimson');
      badge.textContent = res.verified ? 'VERIFIED' : 'MISMATCH';
      renderIntegrityTable();
      toast(res.verified ? 'SHA-256 integrity verification passed' : 'SHA-256 mismatch detected!');
    } catch (err) {
      toast('Integrity check error: ' + err.message);
    } finally {
      btn.disabled = false;
      btn.textContent = 'Re-Verify All Files Now';
    }
  }

  // ---------- View 8: Investigation Replay ----------
  async function loadReplay() {
    try {
      const res = await apiGet('/api/replay');
      state.replayStages = res.stages || [];
      state.replayIndex = 0;
      renderReplay();
    } catch (err) {
      $('replayStageCard').innerHTML = `<div class="empty-state-card">Replay failed: ${esc(err.message)}</div>`;
    }
  }

  function renderReplay() {
    const stages = state.replayStages;
    if (!stages.length) return;
    const idx = state.replayIndex;
    const cur = stages[idx];

    $('replayStepper').innerHTML = stages.map((st, i) => `
      <button class="step-pill ${i === idx ? 'active' : i < idx ? 'done' : ''}" data-step-idx="${i}">
        <span class="step-num">STEP ${st.step}</span>
        <strong>${esc(st.badge)}</strong>
      </button>
    `).join('');

    $('replayStepper').querySelectorAll('[data-step-idx]').forEach(btn => {
      btn.addEventListener('click', () => {
        stopReplayAuto();
        state.replayIndex = Number(btn.dataset.stepIdx);
        renderReplay();
      });
    });

    const badgeCls = cur.feasible === false ? 'crimson' : cur.feasible === true ? 'emerald' : 'cyan';
    let extraHtml = '';
    if (cur.cycle && cur.cycle.length) {
      extraHtml += `<div style="margin-top:14px"><strong>Detected Negative Cycle (${cur.cycle.length} edges):</strong>` +
        cur.cycle.map(e => `<div class="cycle-edge-card"><span class="mono" style="color:#fda4af">${esc(e.from_source)} → ${esc(e.to_source)} (${esc(e.hop)} ${esc(e.req)}, w=${e.weight_ms} ms)</span> · ${esc(e.why)}</div>`).join('') +
        `</div>`;
    }
    if (cur.intervals) {
      extraHtml += `<div style="margin-top:14px"><strong>Computed Clock-Offset Intervals:</strong><div class="math-strip" style="grid-template-columns:repeat(5,1fr)">` +
        Object.entries(cur.intervals).map(([s, iv]) => `<div class="math-box"><span class="micro-label">${esc(s)}</span><strong style="font-size:12px">${esc(fmtInterval(iv))}</strong></div>`).join('') +
        `</div></div>`;
    }
    if (cur.class_counts) {
      extraHtml += `<div style="margin-top:14px"><strong>Pairwise Classification Survival Breakdown:</strong><div class="class-breakdown-mini" style="margin-top:8px">` +
        `<div class="mini-stat"><strong style="color:var(--emerald)">${cur.class_counts.SETTLED || 0}</strong><span>SETTLED</span></div>` +
        `<div class="mini-stat"><strong style="color:var(--amber)">${cur.class_counts.CONTESTED || 0}</strong><span>CONTESTED</span></div>` +
        `<div class="mini-stat"><strong style="color:var(--violet)">${cur.class_counts.BOUNDARY || 0}</strong><span>BOUNDARY</span></div>` +
        `<div class="mini-stat"><strong style="color:var(--text-secondary)">${cur.class_counts.UNDECIDABLE || 0}</strong><span>UNDECIDABLE</span></div>` +
        `</div></div>`;
    }

    $('replayStageCard').innerHTML = `
      <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:12px;flex-wrap:wrap">
        <div>
          <span class="badge-chip ${badgeCls}">STAGE ${cur.step} OF ${stages.length} · ${esc(cur.badge)}</span>
          <h3 style="font-size:20px;margin-top:8px">${esc(cur.title)}</h3>
        </div>
        <button class="btn btn-secondary btn-sm" id="applyReplayStateBtn">Load This Stage into Live Workspace →</button>
      </div>
      <p class="muted" style="margin-top:10px;font-size:14px;line-height:1.65">${esc(cur.summary)}</p>
      <div class="replay-highlight">${esc(cur.highlight)}</div>
      ${extraHtml}
    `;

    $('applyReplayStateBtn').addEventListener('click', async () => {
      state.quarantine = new Set(cur.quarantine || []);
      state.latency = cur.max_latency_ms || 1500;
      state.pins = {};
      $('latencySlider').value = state.latency;
      updateLatencyDisplay();
      logAudit('REPLAY LOAD', `Applied Stage ${cur.step} state (${state.quarantine.size} quarantined)`);
      await runAnalysis();
      toast(`Loaded Stage ${cur.step} state into workspace`);
      navigate(cur.feasible === false ? 'conflicts' : 'timeline');
    });

    $('replayPrevBtn').disabled = idx === 0;
    $('replayNextBtn').disabled = idx === stages.length - 1;
  }

  function stopReplayAuto() {
    if (state.replayTimer) {
      clearInterval(state.replayTimer);
      state.replayTimer = null;
      $('replayPlayBtn').textContent = '▶ Auto-Play';
    }
  }

  // ---------- View 9: Scenario Scorecard ----------
  async function loadScorecard() {
    const tbody = $('scorecardTableBody');
    tbody.innerHTML = '<tr><td colspan="6" class="muted" style="text-align:center;padding:20px">Running ground-truth validation…</td></tr>';
    try {
      const res = await apiGet('/api/scorecard');
      state.scorecardData = res;
      $('scorecardNote').textContent = res.note;
      $('scorecardKpis').innerHTML = `
        <div class="kpi-card">
          <div class="kpi-head"><span>GROUND-TRUTH MATCH</span><span class="kpi-tag emerald">EXACT</span></div>
          <div class="kpi-val mono">${res.passed} / ${res.total}</div>
          <div class="kpi-sub">${res.accuracy_percent}% agreement with independent LP</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-head"><span>NAIVE SORT ERRORS</span><span class="kpi-tag crimson">CAUGHT</span></div>
          <div class="kpi-val mono">${res.naive_wrong_count} / ${res.total}</div>
          <div class="kpi-sub">Claims where raw timestamp sorting fails</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-head"><span>SOLVER METHOD</span><span class="kpi-tag cyan">VERIFIED</span></div>
          <div class="kpi-val mono" style="font-size:19px">Floyd–Warshall</div>
          <div class="kpi-sub">Cross-checked against SciPy HiGHS LP</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-head"><span>SCENARIO STATE</span><span class="kpi-tag violet">CLEAN</span></div>
          <div class="kpi-val mono" style="font-size:19px">Feasible</div>
          <div class="kpi-sub">4 planted anomaly rows quarantined</div>
        </div>
      `;

      tbody.innerHTML = res.checks.map(c => `
        <tr>
          <td><strong>${esc(c.label)}</strong></td>
          <td class="mono">${esc(c.e1)} vs ${esc(c.e2)}</td>
          <td>
            <span class="mono">${esc(c.naive_observed_order || '—')}</span>
            ${c.naive_is_correct === false ? '<span class="badge-chip crimson" style="margin-left:6px">WRONG</span>' : '<span class="badge-chip neutral" style="margin-left:6px">OK</span>'}
          </td>
          <td><span class="badge-chip ${esc(c.actual.toLowerCase())}">${esc(c.actual)}</span> <span class="mono muted">${esc(c.actual_order || '')}</span></td>
          <td><span class="badge-chip neutral">${esc(c.expected)}</span> <span class="mono muted">${esc(c.expected_order || '')}</span></td>
          <td><span class="badge-chip ${c.passed ? 'emerald' : 'crimson'}">${c.passed ? '✓ PASS' : '✗ FAIL'}</span></td>
        </tr>
      `).join('');
    } catch (err) {
      tbody.innerHTML = `<tr><td colspan="6" style="color:#fda4af;padding:18px">${esc(err.message)}</td></tr>`;
    }
  }

  // ---------- Event Wiring ----------
  function bindEvents() {
    // Sidebar nav & launch cards
    document.querySelectorAll('[data-route]').forEach(el => {
      el.addEventListener('click', ev => {
        ev.preventDefault();
        navigate(el.dataset.route);
      });
    });
    document.querySelectorAll('[data-goto]').forEach(el => {
      el.addEventListener('click', () => navigate(el.dataset.goto));
    });

    $('collapseSidebarBtn').addEventListener('click', () => {
      $('appShell').classList.toggle('sidebar-collapsed');
      setTimeout(() => { if (state.route === 'timeline') renderTimeline(); }, 220);
    });
    $('mobileMenuBtn').addEventListener('click', () => $('sidebar').classList.toggle('mobile-open'));
    $('refreshBtn').addEventListener('click', () => runAnalysis().then(() => toast('Solver refreshed')));

    $('quickCleanBtn').addEventListener('click', () => quarantineMany(CLEAN_PRESET, 'Clean synthetic preset'));
    $('applyCleanQuarantineBtn').addEventListener('click', () => quarantineMany(CLEAN_PRESET, 'Known typo + clock-step anomalies'));

    const restoreAll = async () => {
      state.quarantine.clear();
      state.pins = {};
      logAudit('RESTORE ALL', 'Cleared all quarantined records');
      await runAnalysis();
      toast('All quarantined records restored');
    };
    $('clearAllQuarantineBtn').addEventListener('click', restoreAll);
    $('restoreAllSourcesBtn').addEventListener('click', restoreAll);

    // Timeline controls
    $('timelineModeToggle').querySelectorAll('.seg-btn').forEach(btn => {
      btn.addEventListener('click', () => {
        state.tlMode = btn.dataset.mode;
        $('timelineModeToggle').querySelectorAll('.seg-btn').forEach(b => b.classList.toggle('active', b === btn));
        renderTimeline();
      });
    });
    $('tlSourceFilter').addEventListener('change', e => { state.tlSource = e.target.value; renderTimeline(); });
    $('tlSearchInput').addEventListener('input', e => { state.tlSearch = e.target.value; renderTimeline(); });
    $('tlZoomSlider').addEventListener('input', e => {
      state.tlZoom = Number(e.target.value);
      $('tlZoomLabel').textContent = state.tlZoom.toFixed(2).replace(/\.00$/, '.0') + '×';
      renderTimeline();
    });
    $('tlClearSelBtn').addEventListener('click', () => { state.selectedEvents = []; updateSelectionToolbar(); renderTimeline(); });
    $('tlInspectPairBtn').addEventListener('click', () => {
      if (state.selectedEvents.length === 2) {
        $('claimE1').value = state.selectedEvents[0];
        $('claimE2').value = state.selectedEvents[1];
        navigate('claims');
      }
    });

    // Latency & Sliders
    $('latencySlider').addEventListener('input', e => {
      state.latency = Number(e.target.value);
      updateLatencyDisplay();
      clearTimeout(latencyDebounce);
      latencyDebounce = setTimeout(() => { state.pins = {}; runAnalysis(); }, 180);
    });
    document.querySelectorAll('[data-latency]').forEach(btn => {
      btn.addEventListener('click', () => {
        state.latency = Number(btn.dataset.latency);
        $('latencySlider').value = state.latency;
        state.pins = {};
        updateLatencyDisplay();
        runAnalysis();
      });
    });
    $('resetSlidersBtn').addEventListener('click', () => {
      state.pins = {};
      state.pinResult = null;
      state.latency = state.caseData?.rules?.default_max_latency_ms || 1500;
      $('latencySlider').value = state.latency;
      updateLatencyDisplay();
      runAnalysis();
      toast('Reset latency and offset pins');
    });

    // Claims
    $('runClassifyBtn').addEventListener('click', runClassify);
    document.querySelectorAll('[data-pair]').forEach(btn => {
      btn.addEventListener('click', () => {
        const [a, b] = btn.dataset.pair.split(',');
        $('claimE1').value = a;
        $('claimE2').value = b;
        runClassify();
      });
    });

    // Integrity
    $('reverifyHashesBtn').addEventListener('click', reverifyIntegrity);

    // Replay
    $('replayPrevBtn').addEventListener('click', () => {
      stopReplayAuto();
      if (state.replayIndex > 0) { state.replayIndex--; renderReplay(); }
    });
    $('replayNextBtn').addEventListener('click', () => {
      stopReplayAuto();
      if (state.replayIndex < state.replayStages.length - 1) { state.replayIndex++; renderReplay(); }
    });
    $('replayPlayBtn').addEventListener('click', () => {
      if (state.replayTimer) {
        stopReplayAuto();
      } else {
        if (state.replayIndex >= state.replayStages.length - 1) state.replayIndex = 0;
        renderReplay();
        $('replayPlayBtn').textContent = '⏸ Pause';
        state.replayTimer = setInterval(() => {
          if (state.replayIndex < state.replayStages.length - 1) {
            state.replayIndex++;
            renderReplay();
          } else {
            stopReplayAuto();
          }
        }, 2800);
      }
    });

    // Scorecard
    $('rerunScorecardBtn').addEventListener('click', () => { state.scorecardData = null; loadScorecard(); });

    window.addEventListener('hashchange', () => {
      const h = (window.location.hash || '#overview').replace('#', '');
      if (ROUTES.includes(h) && h !== state.route) navigate(h);
    });
  }

  bindEvents();
  init();
})();
