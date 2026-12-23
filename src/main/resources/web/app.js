/* OmniBurp dashboard core: API client, router, live polling and shared UI helpers. */
(function () {
  'use strict';
  const OB = (window.OB = { views: {}, state: {} });

  // ------------------------------------------------------------------ token
  const qs = new URLSearchParams(location.search);
  let token = qs.get('t') || sessionStorage.getItem('ob.token') || '';
  if (qs.get('t')) {
    sessionStorage.setItem('ob.token', token);
    history.replaceState(null, '', location.pathname + (location.hash || '#/overview'));
  }
  OB.token = () => token;

  OB.api = async function (path, opts = {}) {
    const o = { method: opts.method || 'GET', headers: { 'X-OmniBurp-Token': token } };
    if (opts.body !== undefined) {
      o.method = opts.method || 'POST';
      o.headers['Content-Type'] = 'application/json';
      o.body = JSON.stringify(opts.body);
    }
    const r = await fetch(path, o);
    const text = await r.text();
    let data = null;
    try { data = text ? JSON.parse(text) : null; } catch (e) { data = text; }
    if (!r.ok) {
      const err = new Error((data && data.error) || r.status + ' ' + r.statusText);
      err.status = r.status;
      throw err;
    }
    return data;
  };
  OB.post = (path, body) => OB.api(path, { method: 'POST', body: body === undefined ? {} : body });
  OB.withToken = (path) => path + (path.includes('?') ? '&' : '?') + 't=' + encodeURIComponent(token);

  // ------------------------------------------------------------------ i18n
  // Source-string keyed dictionary: OB.t('English') returns the current language's string,
  // falling back to the English source when a translation is missing. Dictionary lives in i18n.js.
  OB.DICT = OB.DICT || {};
  OB.lang = 'en';
  OB.t = function (s) {
    const d = OB.DICT[OB.lang];
    const v = d ? d[s] : undefined;
    return v === undefined || v === null ? s : v;
  };
  function translateChrome() {
    document.documentElement.lang = OB.lang;
    document.querySelectorAll('[data-i18n]').forEach((el) => { el.textContent = OB.t(el.getAttribute('data-i18n')); });
    document.querySelectorAll('[data-i18n-title]').forEach((el) => { el.title = OB.t(el.getAttribute('data-i18n-title')); });
    const lb = document.getElementById('ob-lang');
    if (lb) lb.textContent = OB.lang === 'ko' ? 'English' : '한국어';
  }
  OB.setLang = function (l) {
    OB.lang = l;
    OB.store.set('lang', l);
    translateChrome();
    route();
  };

  // ------------------------------------------------------------------ helpers
  const ESC = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
  OB.esc = (s) => String(s === undefined || s === null ? '' : s).replace(/[&<>"']/g, (c) => ESC[c]);
  OB.el = function (html) {
    const t = document.createElement('template');
    t.innerHTML = html.trim();
    return t.content.firstElementChild;
  };
  OB.$ = (root, sel) => root.querySelector(sel);
  OB.$$ = (root, sel) => Array.from(root.querySelectorAll(sel));
  OB.fmt = (n) => (n === undefined || n === null ? '–' : Number(n).toLocaleString());
  OB.ago = function (ts) {
    if (!ts) return '–';
    const s = Math.max(0, Math.round((Date.now() - ts) / 1000));
    if (s < 60) return s + 's ago';
    if (s < 3600) return Math.round(s / 60) + 'm ago';
    if (s < 86400) return Math.round(s / 3600) + 'h ago';
    return new Date(ts).toLocaleString();
  };
  OB.dur = (a, b) => (a && b ? ((b - a) / 1000).toFixed(1) + 's' : a ? ((Date.now() - a) / 1000).toFixed(0) + 's' : '');
  OB.methodBadge = function (m) {
    const known = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'WS'];
    return `<span class="badge m-badge m-${known.includes(m) ? m : 'OTHER'}">${OB.esc(m)}</span>`;
  };
  OB.statusBadge = function (s) {
    s = Number(s);
    const cls = !s ? 'secondary' : s < 300 ? 'success' : s < 400 ? 'info' : s < 500 ? 'warning' : 'danger';
    return `<span class="badge text-bg-${cls} mono">${s || '–'}</span>`;
  };
  OB.flagBadge = (f) => `<span class="badge flag flag-${OB.esc(f)} text-bg-secondary">${OB.esc(f)}</span>`;
  /** Path of an endpoint, with the operation when several share one URL (GraphQL, SOAP, postbacks, WebSocket messages). */
  OB.pathLabel = (e) => OB.esc(e.path) + (e.operation ? ` <span class="badge op-badge">${OB.esc(e.operation)}</span>` : '');
  OB.pathTitle = (e) => OB.esc(e.path + (e.operation ? ' · ' + e.operation : ''));

  // Traffic kinds. Static files and preflights are collected too, but hidden until asked for.
  OB.KINDS = ['api', 'graphql', 'soap', 'websocket', 'stream', 'page', 'static', 'preflight'];
  OB.hiddenKinds = new Set(['static', 'preflight']);
  /** Toggle chips with counts; {@code hidden} is the set of kinds switched off. */
  OB.kindChips = function (box, items, hidden, onChange) {
    const n = {};
    items.forEach((e) => { n[e.kind] = (n[e.kind] || 0) + 1; });
    const kinds = OB.KINDS.filter((k) => n[k]);
    box.innerHTML = kinds.length < 2 && !kinds.some((k) => hidden.has(k)) ? '' : kinds.map((k) =>
      `<button type="button" class="kind-chip ${hidden.has(k) ? '' : 'on'}" data-kind="${k}" aria-pressed="${!hidden.has(k)}">${OB.t(k)} <b>${n[k]}</b></button>`).join('');
    box.onclick = (ev) => {
      const b = ev.target.closest('[data-kind]');
      if (!b) return;
      if (hidden.has(b.dataset.kind)) hidden.delete(b.dataset.kind); else hidden.add(b.dataset.kind);
      onChange();
    };
  };
  OB.sevBadge = (s) => `<span class="badge sev-${OB.esc(s)}">${OB.esc(s)}</span>`;
  OB.jobBadge = function (s) {
    const map = { queued: 'secondary', running: 'primary', done: 'success', failed: 'danger', cancelled: 'warning' };
    return `<span class="badge text-bg-${map[s] || 'secondary'}">${OB.esc(s)}</span>${s === 'running' ? ' <span class="spinner-border spinner-border-sm align-middle"></span>' : ''}`;
  };
  OB.raw = (s, cls) => `<pre class="raw ${cls || ''}">${OB.esc(s || '')}</pre>`;
  OB.empty = (msg) => `<div class="empty">${msg}</div>`;

  OB.toast = function (msg, kind) {
    const t = OB.el(`<div class="toast align-items-center text-bg-${kind || 'secondary'} border-0" role="alert">
      <div class="d-flex"><div class="toast-body">${OB.esc(msg)}</div>
      <button type="button" class="btn-close btn-close-white me-2 m-auto" data-bs-dismiss="toast"></button></div></div>`);
    document.getElementById('ob-toasts').appendChild(t);
    const bt = new bootstrap.Toast(t, { delay: kind === 'danger' ? 7000 : 3500 });
    t.addEventListener('hidden.bs.toast', () => t.remove());
    bt.show();
  };
  OB.fail = (e) => OB.toast(e && e.message ? e.message : String(e), 'danger');

  let modal;
  OB.modal = function (title, html) {
    document.getElementById('ob-modal-title').textContent = title;
    const body = document.getElementById('ob-modal-body');
    body.innerHTML = html;
    modal = modal || new bootstrap.Modal(document.getElementById('ob-modal'));
    modal.show();
    return body;
  };

  /** Finding details with its evidence, shared by scanner and AI results. */
  OB.showFinding = function (f, reportPath) {
    const extra = f.extra ? Object.entries(f.extra).map(([k, v]) => `<dt>${OB.esc(k)}</dt><dd class="mono small">${OB.esc(v)}</dd>`).join('') : '';
    const body = OB.modal(`${f.severity.toUpperCase()} · ${f.title}`, `
      <dl class="kv mb-2">
        <dt>Check</dt><dd>${OB.esc(f.checkName)} <span class="text-body-secondary">(${OB.esc(f.category)})</span> · confidence <b>${OB.esc(f.confidence)}</b></dd>
        ${f.url ? `<dt>URL</dt><dd class="mono small">${f.method ? OB.esc(f.method) + ' ' : ''}${OB.esc(f.url)}</dd>` : ''}
        ${f.location ? `<dt>Where</dt><dd class="mono small">${OB.esc(f.location)}</dd>` : ''}
        ${f.payload ? `<dt>Payload</dt><dd class="mono small">${OB.esc(f.payload)}</dd>` : ''}
        ${extra}</dl>
      ${f.detail ? `<div class="mb-2">${OB.esc(f.detail).replace(/\n/g, '<br>')}</div>` : ''}
      ${f.evidence ? `<div class="form-label">Evidence</div>${OB.raw(f.evidence)}` : ''}
      ${f.remediation ? `<div class="alert alert-secondary small mt-2 mb-2"><b>Remediation:</b> ${OB.esc(f.remediation).replace(/\n/g, '<br>')}</div>` : ''}
      ${f.endpointId ? `<div class="d-flex gap-2 mb-2"><button class="btn btn-sm btn-outline-secondary" id="sf-ep">Open endpoint</button>
        <button class="btn btn-sm btn-outline-secondary" id="sf-fuzz">Fuzz this endpoint</button></div>` : ''}
      ${f.request || f.response ? OB.reqResp(f.request || '', f.response || '') : ''}
      ${reportPath ? OB.reportButtons(reportPath) : ''}`);
    const close = () => bootstrap.Modal.getInstance(document.getElementById('ob-modal')).hide();
    const ep = body.querySelector('#sf-ep');
    if (ep) ep.addEventListener('click', () => { close(); OB.go('endpoints', { id: f.endpointId }); });
    const fz = body.querySelector('#sf-fuzz');
    if (fz) fz.addEventListener('click', () => { close(); OB.go('fuzzer', { ids: [f.endpointId] }); });
  };

  // ------------------------------------------------------------------ reports and recommendations

  /** Copy / download of a report, ready to be submitted to a bug bounty programme. */
  OB.reportButtons = (path) => `<div class="d-flex gap-2 mt-3 align-items-center"><button type="button" class="btn btn-sm btn-accent" data-report="${OB.esc(path)}">${OB.t('Copy report')}</button>
      <a class="btn btn-sm btn-outline-secondary" href="${OB.esc(OB.withToken(path + '?download=1&lang=' + OB.lang))}">${OB.t('Download report')}</a>
      <span class="small text-body-secondary">${OB.t('Credentials are masked. Check the report before you submit it.')}</span></div>`;
  document.addEventListener('click', async (ev) => {
    const b = ev.target.closest('[data-report]');
    if (!b) return;
    try { OB.copy(await OB.api(b.dataset.report + '?lang=' + OB.lang), OB.t('Report')); } catch (e) { OB.fail(e); }
  });

  const PRIORITY = { high: 'high', medium: 'medium', low: 'low' };
  /** Recommended tests; each one starts with a click and sends nothing before that. {@code label(id)} names an endpoint. */
  OB.suggestionsHtml = (list, label) => list.map((s) => {
    const points = Object.keys(s.payloads || {}), n = points.reduce((a, k) => a + s.payloads[k].length, 0);
    const line = (k, v) => (v ? `<dt>${OB.t(k)}</dt><dd>${OB.esc(v).replace(/\n/g, '<br>')}</dd>` : '');
    return `<div class="suggestion" data-sg="${OB.esc(s.id)}"><div class="d-flex gap-2 align-items-center flex-wrap">${OB.sevBadge(PRIORITY[s.priority] || 'info')}<b>${OB.esc(s.title)}</b>
        ${s.vulnClass ? `<span class="chip m-0">${OB.esc(s.vulnClass)}</span>` : ''}</div>
      ${label ? `<div class="small mono text-body-secondary ellipsis">${label(s.endpointId)}</div>` : ''}
      <dl class="kv my-1">${line('Why here', s.why)}${line('Tactic', s.tactic)}${line('Proof', s.expected)}${line('Impact', s.impact)}</dl>
      ${points.map((k) => `<div class="small mb-1"><span class="mono text-body-secondary">${OB.esc(k)}</span> ${s.payloads[k].map((p) => `<button type="button" class="chip payload" data-copy="${OB.esc(p)}" title="${OB.t('Copy')}">${OB.esc(p)}</button>`).join('')}</div>`).join('')}
      <div class="d-flex gap-2 mt-2 flex-wrap">
        ${n ? `<button type="button" class="btn btn-sm btn-accent" data-sg-fuzz>${OB.t('Send {n} payload(s)').replace('{n}', n)}</button>` : ''}
        ${(s.sets || []).length ? `<button type="button" class="btn btn-sm btn-outline-secondary" data-sg-smart>${OB.t('Smart fuzz')}: ${OB.esc(s.sets.join(', '))}</button>` : ''}
        ${(s.checks || []).length ? `<button type="button" class="btn btn-sm btn-outline-secondary" data-sg-scan>${OB.t('Run checks')}: ${OB.esc(s.checks.join(', '))}</button>` : ''}
        <button type="button" class="btn btn-sm btn-outline-secondary" data-sg-ai>${OB.t('Let the AI test it')}</button></div></div>`;
  }).join('');

  /** Handles clicks inside {@link OB.suggestionsHtml}; returns false for clicks that are not its own. */
  OB.suggestionClick = async function (ev, find) {
    const t = ev.target, copy = t.closest('[data-copy]'), box = t.closest('[data-sg]');
    if (copy) { OB.copy(copy.dataset.copy, OB.t('Payload')); return true; }
    if (!box || !t.closest('button')) return false;
    const s = find(box.dataset.sg);
    if (!s) return true;
    try {
      if (t.closest('[data-sg-fuzz]')) {
        await OB.post('/api/fuzz/jobs', { endpointIds: [s.endpointId], points: Object.keys(s.payloads), pointPayloads: s.payloads, encode: true, pathSyntax: true });
        OB.go('fuzzer', { ids: [s.endpointId] });
      } else if (t.closest('[data-sg-smart]')) {
        await OB.post('/api/fuzz/jobs', { endpointIds: [s.endpointId], points: Object.keys(s.payloads || {}), payload: { type: 'SMART', sets: s.sets }, encode: true });
        OB.go('fuzzer', { ids: [s.endpointId] });
      } else if (t.closest('[data-sg-scan]')) {
        await OB.post('/api/scan/jobs', { endpointIds: [s.endpointId], checks: s.checks, options: {} });
        OB.go('scanner', { ids: [s.endpointId] });
      } else if (t.closest('[data-sg-ai]')) {
        OB.go('ai', { mode: 'test', ids: [s.endpointId], goal: [s.title, s.why, s.tactic, s.expected].filter(Boolean).join('\n') });
      }
    } catch (e) { OB.fail(e); }
    return true;
  };

  /** Request/response side by side. */
  OB.reqResp = (req, resp) => `<div class="row g-2"><div class="col-lg-6"><div class="form-label">Request</div>${OB.raw(req, 'tall')}</div>
      <div class="col-lg-6"><div class="form-label">Response</div>${OB.raw(resp, 'tall')}</div></div>`;

  OB.store = {
    get(k, d) { try { const v = localStorage.getItem('ob.' + k); return v === null ? d : JSON.parse(v); } catch (e) { return d; } },
    set(k, v) { try { localStorage.setItem('ob.' + k, JSON.stringify(v)); } catch (e) { /* ignore */ } },
  };

  // ------------------------------------------------------------------ endpoint picker
  /**
   * Checkbox list of collected endpoints with search, host filter and an "external only" toggle.
   * opts: { key, badges(item) -> html, preselect: [ids], onChange(selectedIds) }
   */
  OB.picker = function (container, opts) {
    opts = opts || {};
    let items = [];
    const selected = new Set(opts.preselect || []);
    const hidden = new Set(OB.hiddenKinds);
    container.innerHTML = `
      <div class="d-flex gap-2 mb-2 flex-wrap">
        <input class="form-control form-control-sm flex-grow-1" style="min-width:140px" placeholder="${OB.t('Search host / path')}" data-r="q">
        <select class="form-select form-select-sm" style="width:auto;max-width:200px" data-r="host"><option value="">${OB.t('All hosts')}</option></select>
        <div class="form-check form-switch m-0 d-flex align-items-center gap-1"><input class="form-check-input" type="checkbox" data-r="ext"><label class="small">${OB.t('External')}</label></div>
      </div>
      <div class="kind-chips mb-2" data-r="kinds"></div>
      <div class="d-flex justify-content-between align-items-center mb-1 small text-body-secondary">
        <div><a href="#" data-r="all">${OB.t('select visible')}</a> · <a href="#" data-r="none">${OB.t('clear')}</a></div><div data-r="count"></div>
      </div>
      <div class="picker-list" data-r="list"></div>`;
    const $ = (r) => container.querySelector(`[data-r="${r}"]`);
    const render = () => {
      const q = $('q').value.trim().toLowerCase();
      const host = $('host').value;
      const ext = $('ext').checked;
      OB.kindChips($('kinds'), items, hidden, render);
      const vis = items.filter((e) => (!host || e.host === host) && (!ext || e.external) && (!hidden.has(e.kind) || selected.has(e.id))
        && (!q || (e.host + e.path + ' ' + (e.operation || '') + ' ' + e.method).toLowerCase().includes(q)));
      const list = $('list');
      if (!items.length) list.innerHTML = OB.empty(OB.t('No endpoints collected yet — browse the target through Burp.'));
      else if (!vis.length) list.innerHTML = OB.empty(OB.t('No endpoint matches the filter.'));
      else list.innerHTML = vis.slice(0, 800).map((e) => `
        <label class="picker-row" data-id="${OB.esc(e.id)}">
          <input class="form-check-input" type="checkbox" ${selected.has(e.id) ? 'checked' : ''}>
          ${OB.methodBadge(e.method)}
          <div class="path"><span class="ellipsis mono" title="${OB.pathTitle(e)}">${OB.pathLabel(e)}</span>
            <span class="host ellipsis">${OB.esc(e.host)}</span></div>
          <div class="text-nowrap">${opts.badges ? opts.badges(e) : ''}</div>
        </label>`).join('');
      $('count').textContent = OB.t('{a} selected · {b}/{c} shown').replace('{a}', selected.size).replace('{b}', vis.length).replace('{c}', items.length);
      container._visible = vis;
    };
    const fire = () => { render(); if (opts.onChange) opts.onChange(Array.from(selected)); };
    $('list').addEventListener('change', (ev) => {
      const row = ev.target.closest('.picker-row');
      if (!row) return;
      if (ev.target.checked) selected.add(row.dataset.id); else selected.delete(row.dataset.id);
      fire();
    });
    ['q', 'host', 'ext'].forEach((r) => $(r).addEventListener(r === 'q' ? 'input' : 'change', render));
    $('all').addEventListener('click', (e) => { e.preventDefault(); (container._visible || []).forEach((i) => selected.add(i.id)); fire(); });
    $('none').addEventListener('click', (e) => { e.preventDefault(); selected.clear(); fire(); });
    return {
      setItems(list) {
        items = list || [];
        const ids = new Set(items.map((i) => i.id));
        Array.from(selected).forEach((id) => { if (!ids.has(id)) selected.delete(id); });
        const hosts = Array.from(new Set(items.map((i) => i.host))).sort();
        const cur = $('host').value;
        $('host').innerHTML = `<option value="">${OB.t('All hosts')}</option>` + hosts.map((h) => `<option ${h === cur ? 'selected' : ''}>${OB.esc(h)}</option>`).join('');
        render();
      },
      selected: () => Array.from(selected),
      items: () => items,
      select(ids) { ids.forEach((i) => selected.add(i)); fire(); },
    };
  };

  OB.copy = async function (text, what) {
    try { await navigator.clipboard.writeText(text); OB.toast((what || 'Text') + ' copied', 'success'); } catch (e) { OB.toast('Clipboard unavailable — select and copy manually', 'warning'); }
  };

  /** Selecting text inside any request / response viewer offers "Decode selection" (opens the Decoder). */
  function initSelectionDecode() {
    const btn = document.getElementById('ob-decode-sel');
    let pending = '';
    document.addEventListener('mouseup', (ev) => {
      if (ev.target === btn) return;
      setTimeout(() => {
        const sel = window.getSelection();
        const text = sel ? sel.toString().trim() : '';
        const node = sel && sel.anchorNode ? (sel.anchorNode.nodeType === 1 ? sel.anchorNode : sel.anchorNode.parentElement) : null;
        if (text.length < 4 || text.length > 200000 || !node || !node.closest('pre.raw, textarea.decodable')) { btn.hidden = true; return; }
        pending = text;
        btn.style.left = Math.min(window.innerWidth - 150, ev.clientX + 8) + 'px';
        btn.style.top = Math.max(8, ev.clientY - 38) + 'px';
        btn.hidden = false;
      }, 0);
    });
    document.addEventListener('scroll', () => { btn.hidden = true; }, true);
    btn.addEventListener('mousedown', (ev) => ev.preventDefault());
    btn.addEventListener('click', () => {
      btn.hidden = true;
      if (bootstrap.Modal.getInstance(document.getElementById('ob-modal'))) bootstrap.Modal.getInstance(document.getElementById('ob-modal')).hide();
      OB.go('decoder', { input: pending });
    });
  }

  /** Simple poller that only runs while the view is mounted. */
  OB.poller = function (fn, ms) {
    let timer = null, stopped = false;
    const tick = async () => {
      if (stopped) return;
      try { await fn(); } catch (e) { /* keep polling */ }
      if (!stopped) timer = setTimeout(tick, ms);
    };
    tick();
    return { stop() { stopped = true; clearTimeout(timer); } };
  };

  // ------------------------------------------------------------------ router & live data
  let current = null, currentName = null;
  OB.register = (name, view) => { OB.views[name] = view; };
  OB.go = (name, state) => {
    if (state) OB.state[name] = state;
    if (location.hash === '#/' + name) route(); else location.hash = '#/' + name;
  };

  function route() {
    const name = (location.hash.replace(/^#\/?/, '').split('?')[0]) || 'overview';
    const view = OB.views[name] || OB.views.overview;
    const resolved = OB.views[name] ? name : 'overview';
    if (current && current.unmount) { try { current.unmount(); } catch (e) { console.error(e); } }
    document.querySelectorAll('#ob-nav .nav-link').forEach((a) => a.classList.toggle('active', a.dataset.view === resolved));
    const root = document.getElementById('ob-view');
    root.innerHTML = '';
    window.scrollTo(0, 0);
    current = view;
    currentName = resolved;
    document.title = 'OmniBurp · ' + (view.title || resolved);
    try { view.mount(root, OB.state[resolved] || {}); } catch (e) { console.error(e); root.innerHTML = `<div class="alert alert-danger">${OB.esc(e.message)}</div>`; }
    OB.state[resolved] = {};
  }

  /** Tells the user which capture policy is active, because it decides what shows up. */
  OB.scopeHint = function (s) {
    if (!s || s.scopeDefined === undefined) return '';
    if (s.captureMode === 'all') return OB.t('Collecting every request, in scope or not.');
    if (s.captureMode === 'api') return OB.t('Collecting API-like calls only, in scope or not.');
    return s.scopeDefined
      ? OB.t("Collecting everything inside Burp's target scope.") + (s.outOfScope ? ' ' + OB.t('{n} out-of-scope message(s) skipped.').replace('{n}', OB.fmt(s.outOfScope)) : '')
      : OB.t('No target scope is set in Burp, so only API-like calls are collected. Set a scope to collect everything in it.');
  };

  let lastVersion = null;
  async function pollStats() {
    try {
      const s = await OB.api('/api/stats');
      document.getElementById('ob-live').innerHTML = `<span class="text-success">●</span> ${OB.t('live')} · ${OB.fmt(s.endpoints)} ${OB.t('endpoints')}`;
      document.getElementById('ob-banner').innerHTML = '';
      if (lastVersion !== null && s.version !== lastVersion && current && current.onData) current.onData(s);
      lastVersion = s.version;
      OB.stats = s;
    } catch (e) {
      document.getElementById('ob-live').innerHTML = `<span class="text-danger">●</span> ${OB.t('offline')}`;
      if (e.status === 401) {
        document.getElementById('ob-banner').innerHTML = `<div class="alert alert-warning m-3">${OB.t('Missing or invalid access token. Open the dashboard with the URL printed in Burp → Extensions → OmniBurp → Output (it ends with ?t=…).')}</div>`;
      }
    }
  }

  // theme
  function applyTheme(t) {
    document.documentElement.setAttribute('data-bs-theme', t);
    OB.theme = t;
    if (current && current.onTheme) current.onTheme(t);
  }
  OB.isDark = () => document.documentElement.getAttribute('data-bs-theme') === 'dark';

  OB.start = function () {
    OB.lang = OB.store.get('lang', 'ko');
    applyTheme(OB.store.get('theme', 'dark'));
    translateChrome();
    document.getElementById('ob-theme').addEventListener('click', () => {
      const t = OB.isDark() ? 'light' : 'dark';
      OB.store.set('theme', t);
      applyTheme(t);
    });
    const lang = document.getElementById('ob-lang');
    if (lang) lang.addEventListener('click', () => OB.setLang(OB.lang === 'ko' ? 'en' : 'ko'));
    window.addEventListener('hashchange', route);
    initSelectionDecode();
    route();
    pollStats();
    setInterval(pollStats, 2000);
  };
})();
