/* ExtremeVulnFinder console — zero-dependency front end */
(() => {
  'use strict';

  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const fmt = (n) => Number(n ?? 0).toLocaleString();

  const state = {
    view: 'dashboard',
    kind: 'web',
    scans: [],
    activeScan: null,
    findings: [],
    selectedFinding: null,
    stream: null,
    scanFilter: '',
    sevFilter: '',
    search: '',
    stats: null,
  };

  const SEV_COLOR = { critical: '#ff4d6a', high: '#ff8a3d', medium: '#ffc857', low: '#4cc38a', info: '#6b8afd' };
  const SEV_ORDER = ['critical', 'high', 'medium', 'low', 'info'];

  async function api(path, opts) {
    const res = await fetch(path, opts);
    if (!res.ok) {
      let msg = `HTTP ${res.status}`;
      try { const j = await res.json(); if (j.error) msg = j.error; } catch { /* ignore */ }
      throw new Error(msg);
    }
    return res.json();
  }

  /* ---------------- navigation ---------------- */
  function go(view) {
    state.view = view;
    $$('.nav-btn').forEach((b) => b.classList.toggle('active', b.dataset.view === view));
    $$('.view').forEach((v) => v.classList.toggle('active', v.id === `view-${view}`));
    if (view === 'dashboard') loadDashboard();
    if (view === 'findings') loadFindings();
    if (view === 'analytics') loadAnalytics();
    if (view === 'reports') loadReports();
  }
  $$('.nav-btn').forEach((b) => b.addEventListener('click', () => go(b.dataset.view)));
  $$('[data-goto]').forEach((b) => b.addEventListener('click', () => go(b.dataset.goto)));

  function setStatus(text) { $('#status-text').textContent = text; }

  /* ---------------- dashboard ---------------- */
  async function loadDashboard() {
    try {
      const [stats, scans] = await Promise.all([api('/api/stats'), api('/api/scans')]);
      state.stats = stats;
      state.scans = scans;
      renderKpis(stats);
      renderSevChart(stats.bySeverity);
      renderTimeline(stats.timeline);
      renderScanTable(scans);
      setStatus(`Dashboard — ${stats.scans} scans, ${stats.findings} findings`);
    } catch (e) {
      setStatus('Failed to load dashboard: ' + e.message);
    }
  }

  function renderKpis(stats) {
    const crit = stats.bySeverity.critical ?? 0;
    const high = stats.bySeverity.high ?? 0;
    const cells = [
      { label: 'Total scans', value: fmt(stats.scans), cls: '' },
      { label: 'Total findings', value: fmt(stats.findings), cls: '' },
      { label: 'Critical', value: fmt(crit), cls: 'k-critical' },
      { label: 'High severity', value: fmt(high), cls: 'k-high' },
      { label: 'Avg / scan', value: stats.avgFindingsPerScan, cls: '' },
      { label: 'Open targets', value: fmt(stats.byTarget.length), cls: 'k-ok' },
    ];
    $('#kpi-row').innerHTML = cells
      .map((c) => `<div class="kpi ${c.cls}"><div class="kpi-value">${c.value}</div><div class="kpi-label">${esc(c.label)}</div></div>`)
      .join('');
  }

  function renderSevChart(sev) {
    const total = SEV_ORDER.reduce((a, k) => a + (sev[k] ?? 0), 0);
    $('#sev-total').textContent = `${total} findings`;
    const max = Math.max(1, ...SEV_ORDER.map((k) => sev[k] ?? 0));
    $('#sev-chart').innerHTML = SEV_ORDER.map((k) => {
      const v = sev[k] ?? 0;
      return `<div class="sev-row">
        <span class="sev-name">${k}</span>
        <span class="sev-track"><span class="sev-fill" style="width:${(v / max) * 100}%;background:${SEV_COLOR[k]}"></span></span>
        <span class="sev-count">${v}</span>
      </div>`;
    }).join('');
  }

  function renderTimeline(timeline) {
    const el = $('#timeline');
    if (!timeline.length) { el.innerHTML = '<div class="tl-empty">No scan history yet — launch your first scan.</div>'; return; }
    const max = Math.max(1, ...timeline.map((t) => t.findings));
    el.innerHTML = timeline.map((t) => {
      const h = Math.max(2, Math.round((t.findings / max) * 140));
      const critH = t.findings ? Math.round((t.critical / t.findings) * h) : 0;
      return `<div class="tl-col" title="${esc(t.date)} — ${t.findings} findings">
        <div class="tl-bar crit" style="height:${critH}px"></div>
        <div class="tl-bar" style="height:${Math.max(1, h - critH)}px"></div>
      </div>`;
    }).join('');
  }

  function statusBadge(s) {
    const map = { done: 'status-done', running: 'status-running', failed: 'status-failed', stopped: 'status-stopped' };
    return `<span class="badge ${map[s] ?? 'kind'}">${esc(s)}</span>`;
  }

  function renderScanTable(scans) {
    if (!scans.length) { $('#scan-table').innerHTML = '<div class="empty">No scans yet. Launch one from “New Scan”.</div>'; return; }
    const rows = scans.map((s) => {
      const sev = s.bySeverity ?? {};
      const worst = SEV_ORDER.find((k) => (sev[k] ?? 0) > 0);
      return `<tr data-scan="${s.id}">
        <td><span class="badge kind">${esc(s.kind)}</span></td>
        <td class="mono tgt" title="${esc(s.target)}">${esc(s.target)}</td>
        <td>${statusBadge(s.status)}</td>
        <td>${worst ? `<span class="badge ${worst}">${worst}</span>` : '<span class="muted small">—</span>'}</td>
        <td class="mono">${s.findings}</td>
        <td class="mono small muted">${esc((s.startedAt || '').replace('T', ' ').slice(0, 19))}</td>
      </tr>`;
    }).join('');
    $('#scan-table').innerHTML = `<table><thead><tr>
      <th>Type</th><th>Target</th><th>Status</th><th>Worst</th><th>Findings</th><th>Started</th>
    </tr></thead><tbody>${rows}</tbody></table>`;
    $$('#scan-table tbody tr').forEach((tr) => tr.addEventListener('click', async () => {
      openScanInFindings(tr.dataset.scan);
    }));
  }

  async function openScanInFindings(scanId) {
    await loadFindings(scanId);
    go('findings');
  }

  /* ---------------- new scan ---------------- */
  $$('.seg-btn').forEach((b) => b.addEventListener('click', () => {
    state.kind = b.dataset.kind;
    $$('.seg-btn').forEach((x) => x.classList.toggle('active', x === b));
    $('#web-opts').classList.toggle('hidden', state.kind !== 'web');
    $('#code-opts').classList.toggle('hidden', state.kind !== 'code');
    $('#target-input').placeholder = state.kind === 'web'
      ? 'https://app.company.com  or  http://127.0.0.1:4300'
      : './path/to/repo  or  /abs/path/to/source';
  }));

  function logLine(level, message) {
    const c = $('#console');
    const t = new Date().toLocaleTimeString();
    const ln = document.createElement('div');
    ln.className = 'ln';
    ln.innerHTML = `<span class="t">${t}</span><span class="${level}">${esc(message)}</span>`;
    c.appendChild(ln);
    c.scrollTop = c.scrollHeight;
  }

  function renderLiveStats(stats) {
    if (!stats) return;
    const cells = [
      ['requests', stats.requests],
      ['endpoints', stats.endpointsTested],
      ['probes', stats.probesRun],
      ['findings', stats.findings],
    ];
    if (stats.filesScanned !== undefined) {
      cells.push(['files', stats.filesScanned], ['functions', stats.functionsIndexed ?? 0], ['flows', stats.flowsAnalyzed ?? 0], ['critical', stats.bySeverity?.critical ?? 0]);
    }
    $('#live-stats').innerHTML = cells.slice(0, 4)
      .map(([k, v]) => `<div class="live-stat"><b>${fmt(v)}</b><span>${k}</span></div>`)
      .join('');
  }

  function resetLive() {
    $('#console').innerHTML = '';
    $('#progress-bar').style.width = '0%';
    $('#progress-pct').textContent = '0%';
    $('#progress-msg').textContent = 'Starting…';
    $('#live-phase').textContent = 'starting';
    $('#live-stats').innerHTML = '';
    $('#surface-list').innerHTML = '';
    $('#surface-card').classList.add('hidden');
  }

  async function launch() {
    const target = $('#target-input').value.trim();
    const errEl = $('#launch-error');
    errEl.textContent = '';
    errEl.classList.remove('ok');
    if (!target) { errEl.textContent = 'Enter a target first.'; return; }

    const payload = {
      kind: state.kind,
      target,
      authorized: $('#opt-auth').checked,
      authorizedBy: $('#opt-authby').value.trim() || undefined,
    };
    if (state.kind === 'web') {
      payload.depth = Number($('#opt-depth').value) || 2;
      payload.concurrency = Number($('#opt-conc').value) || 6;
      payload.maxRequests = Number($('#opt-budget').value) || 900;
      payload.aggressive = $('#opt-aggressive').checked;
    } else {
      payload.exclude = ($('#opt-exclude').value || '').split(',').map((s) => s.trim()).filter(Boolean);
    }

    try {
      resetLive();
      $('#launch-btn').disabled = true;
      $('#stop-btn').disabled = false;
      const rec = await api('/api/scans', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      state.activeScan = rec.id;
      subscribe(rec.id);
      setStatus(`Scan ${rec.id} launched against ${rec.target}`);
      logLine('info', `scan ${rec.id} started (${rec.kind})`);
    } catch (e) {
      errEl.textContent = e.message;
      $('#launch-btn').disabled = false;
      $('#stop-btn').disabled = true;
      if (/authoriz/i.test(e.message)) logLine('error', e.message);
    }
  }

  function subscribe(scanId) {
    if (state.stream) state.stream.close();
    const es = new EventSource(`/api/stream/${scanId}`);
    state.stream = es;

    const on = (type, fn) => es.addEventListener(type, (ev) => { try { fn(JSON.parse(ev.data)); } catch { /* ignore */ } });

    on('progress', (ev) => {
      const p = ev.payload;
      $('#progress-bar').style.width = `${p.percent}%`;
      $('#progress-pct').textContent = `${p.percent}%`;
      $('#progress-msg').textContent = p.message;
      $('#live-phase').textContent = p.phase;
      renderLiveStats(p.stats);
      setStatus(`${p.phase} — ${p.message}`);
    });
    on('log', (ev) => logLine(ev.payload.level, ev.payload.message));
    on('finding', (ev) => {
      const f = ev.payload;
      logLine('finding', `[${f.severity.toUpperCase()}] ${f.title} — ${f.target}`);
    });
    on('surface', (ev) => {
      const s = ev.payload;
      const card = $('#surface-card');
      card.classList.remove('hidden');
      const list = $('#surface-list');
      if (list.querySelectorAll('.surface-chip').length > 220) return;
      const chip = document.createElement('span');
      chip.className = 'surface-chip';
      chip.textContent = `${s.method} ${s.url.replace(/^https?:\/\//, '')}`;
      chip.title = s.url;
      list.appendChild(chip);
      $('#surface-count').textContent = `${list.querySelectorAll('.surface-chip').length} endpoints`;
    });
    on('done', (ev) => {
      logLine('done', `scan complete — ${ev.payload.findings} findings, ${ev.payload.requests} requests`);
      $('#launch-btn').disabled = false;
      $('#stop-btn').disabled = true;
      setStatus('Scan complete');
      es.close();
      state.stream = null;
      loadDashboard();
    });
    on('error', (ev) => {
      if (ev.payload && ev.payload.message) {
        logLine('error', ev.payload.message);
        setStatus('Scan failed: ' + ev.payload.message);
        $('#launch-btn').disabled = false;
        $('#stop-btn').disabled = true;
      }
    });
  }

  $('#launch-btn').addEventListener('click', launch);
  $('#target-input').addEventListener('keydown', (e) => { if (e.key === 'Enter') launch(); });
  $('#stop-btn').addEventListener('click', async () => {
    if (!state.activeScan) return;
    try { await api(`/api/scans/${state.activeScan}/stop`, { method: 'POST' }); logLine('warn', 'stop requested'); } catch { /* ignore */ }
  });
  $('#refresh-scans').addEventListener('click', loadDashboard);

  /* ---------------- findings ---------------- */
  async function loadFindings(scanId) {
    const scans = await api('/api/scans');
    state.scans = scans;
    const sel = $('#scan-filter');
    const current = scanId || (sel.value && scans.some((s) => s.id === sel.value) ? sel.value : (scans[0] ? scans[0].id : ''));
    sel.innerHTML = scans.length
      ? scans.map((s) => `<option value="${s.id}" ${s.id === current ? 'selected' : ''}>${esc(s.kind.toUpperCase())} · ${esc(s.target)} · ${s.findings} findings</option>`).join('')
      : '<option value="">No scans yet</option>';
    state.scanFilter = current;
    if (!current) { $('#findings-list').innerHTML = '<div class="empty">No scans available.</div>'; return; }
    const rec = await api(`/api/scans/${current}`);
    state.findings = rec.findings;
    renderFindingList();
  }

  function filteredFindings() {
    return state.findings.filter((f) => {
      if (state.sevFilter && f.severity !== state.sevFilter) return false;
      if (state.search) {
        const q = state.search.toLowerCase();
        const hay = `${f.title} ${f.description} ${f.target} ${f.cwe ?? ''} ${f.module} ${f.location?.file ?? ''}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }

  function renderFindingList() {
    const list = filteredFindings();
    if (!list.length) { $('#findings-list').innerHTML = '<div class="empty">No findings match the filters.</div>'; return; }
    $('#findings-list').innerHTML = list.map((f) => `
      <div class="f-item ${state.selectedFinding === f.id ? 'active' : ''}" data-id="${f.id}">
        <div class="f-item-top">
          <span class="badge ${f.severity}">${f.severity}</span>
          <span class="badge kind">CVSS ${f.cvss}</span>
          ${f.confidence === 'confirmed' ? '<span class="badge low">confirmed</span>' : ''}
        </div>
        <div class="f-item-title">${esc(f.title)}</div>
        <div class="f-item-meta">${esc(f.location ? `${f.location.file}:${f.location.line}` : f.target)}</div>
      </div>`).join('');
    $$('#findings-list .f-item').forEach((el) => el.addEventListener('click', () => {
      state.selectedFinding = el.dataset.id;
      renderFindingList();
      renderDetail(state.findings.find((f) => f.id === el.dataset.id));
    }));
    setStatus(`Findings — ${list.length} shown of ${state.findings.length}`);
  }

  function renderDetail(f) {
    const el = $('#finding-detail');
    if (!f) { el.innerHTML = '<div class="empty">Select a finding.</div>'; return; }
    const flowHtml = f.flow && f.flow.length ? `
      <div class="section-title">Dataflow — source to sink</div>
      <div class="flow">
        ${f.flow.map((s) => `
          <div class="flow-step">
            <div class="flow-rail"><span class="flow-node ${s.role}"></span><span class="flow-line"></span></div>
            <div class="flow-body">
              <div class="flow-role">${esc(s.role)}</div>
              <div class="flow-loc">${esc(s.file)}:${s.line} · ${esc(s.symbol)}</div>
              ${s.code ? `<div class="flow-code">${esc(s.code)}</div>` : ''}
            </div>
          </div>`).join('')}
      </div>` : '';

    el.innerHTML = `
      <div class="detail-meta">
        <span class="badge ${f.severity}">${f.severity}</span>
        <span class="badge kind">CVSS ${f.cvss}</span>
        <span class="badge kind">${esc(f.module)}</span>
        ${f.cwe ? `<span class="badge kind">${esc(f.cwe)}</span>` : ''}
        <span class="badge ${f.confidence === 'confirmed' ? 'low' : 'kind'}">${esc(f.confidence)}</span>
      </div>
      <h2>${esc(f.title)}</h2>
      <div class="mono small muted" style="margin-bottom:14px">${esc(f.location ? `${f.location.file}:${f.location.line}` : f.target)}</div>
      <div class="desc">${esc(f.description)}</div>
      ${flowHtml}
      <div class="section-title">Evidence</div>
      <div class="evidence">${esc([f.evidence.request, f.evidence.response, f.evidence.snippet, f.evidence.note ? `note: ${f.evidence.note}` : ''].filter(Boolean).join('\n\n'))}</div>
      <div class="section-title">Remediation</div>
      <div class="remediation">${esc(f.remediation)}</div>
      ${f.owasp ? `<div class="mono small muted" style="margin-top:14px">OWASP ${esc(f.owasp)}</div>` : ''}
    `;
    el.parentElement.scrollTop = 0;
  }

  $('#scan-filter').addEventListener('change', (e) => loadFindings(e.target.value));
  $('#sev-filter').addEventListener('change', (e) => { state.sevFilter = e.target.value; renderFindingList(); });
  $('#search-filter').addEventListener('input', (e) => { state.search = e.target.value; renderFindingList(); });

  /* ---------------- analytics ---------------- */
  async function loadAnalytics() {
    const stats = await api('/api/stats');
    state.stats = stats;

    const maxMod = Math.max(1, ...stats.byModule.map((m) => m.count));
    $('#module-chart').innerHTML = stats.byModule.length ? stats.byModule.map((m) => `
      <div class="hbar">
        <span class="hbar-label" title="${esc(m.module)}">${esc(m.module)}</span>
        <span class="hbar-track"><span class="hbar-fill" style="width:${(m.count / maxMod) * 100}%"></span></span>
        <span class="hbar-val">${m.count}</span>
      </div>`).join('') : '<div class="empty">No data yet.</div>';

    const maxTgt = Math.max(1, ...stats.byTarget.map((t) => t.findings));
    $('#target-chart').innerHTML = stats.byTarget.length ? stats.byTarget.map((t) => `
      <div class="hbar">
        <span class="hbar-label" title="${esc(t.target)}">${esc(t.target.replace(/^https?:\/\//, ''))}</span>
        <span class="hbar-track"><span class="hbar-fill" style="width:${(t.findings / maxTgt) * 100}%;background:${SEV_COLOR[t.worst] ?? '#4f8cff'}"></span></span>
        <span class="hbar-val">${t.findings}</span>
      </div>`).join('') : '<div class="empty">No data yet.</div>';

    const total = SEV_ORDER.reduce((a, k) => a + (stats.bySeverity[k] ?? 0), 0);
    $('#mix-chart').innerHTML = total
      ? SEV_ORDER.filter((k) => stats.bySeverity[k] > 0).map((k) => {
          const v = stats.bySeverity[k];
          return `<span class="mix-seg" style="flex:${v};background:${SEV_COLOR[k]}" title="${k}: ${v}">${(v / total) > 0.08 ? v : ''}</span>`;
        }).join('')
      : '<div class="empty" style="width:100%">No findings recorded yet.</div>';
    setStatus('Analytics refreshed');
  }

  /* ---------------- reports ---------------- */
  async function loadReports() {
    const scans = await api('/api/scans');
    state.scans = scans;
    if (!scans.length) { $('#reports-list').innerHTML = '<div class="empty">No scans to report on yet.</div>'; return; }
    $('#reports-list').innerHTML = scans.map((s) => `
      <div class="report-row">
        <span class="badge kind">${esc(s.kind)}</span>
        <div class="grow">
          <div class="tgt" title="${esc(s.target)}">${esc(s.target)}</div>
          <div class="t2">${esc(s.id)} · ${s.findings} findings · ${esc((s.startedAt || '').slice(0, 19).replace('T', ' '))}</div>
        </div>
        <div class="report-actions">
          <a class="btn small" href="/api/scans/${s.id}/report?format=json&download=1">JSON</a>
          <a class="btn small" href="/api/scans/${s.id}/report?format=md&download=1">Markdown</a>
          <a class="btn small" href="/api/scans/${s.id}/report?format=sarif&download=1">SARIF</a>
        </div>
      </div>`).join('');
    setStatus(`Reports — ${scans.length} scans available for export`);
  }

  /* ---------------- boot ---------------- */
  function tickClock() {
    $('#clock').textContent = new Date().toLocaleTimeString([], { hour12: false });
  }
  setInterval(tickClock, 1000);
  tickClock();

  api('/api/health')
    .then((h) => {
      $('#engine-pill').innerHTML = `<i class="dot dot-green"></i> Engine online · ${h.scans} scans`;
    })
    .catch(() => {
      $('#engine-pill').innerHTML = '<i class="dot dot-red"></i> Engine offline';
    });

  loadDashboard();
})();
