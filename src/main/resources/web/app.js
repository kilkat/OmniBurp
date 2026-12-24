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
    return typeof v === 'string' ? v : s;   // texts from the server may be called "constructor"
  };
  /** Translates a text written by the server: an exact entry, or a pattern when the text carries values. Unknown texts stay as they are. */
  OB.tx = function (s) {
    const text = s === undefined || s === null ? '' : String(s);
    const v = OB.t(text);
    if (v !== text) return v;
    for (const [re, to] of (OB.PATTERNS && OB.PATTERNS[OB.lang]) || []) {
      const m = re.exec(text);
      if (m) return typeof to === 'function' ? to(m) : to.replace(/\$(\d)/g, (_, n) => (m[n] === undefined ? '' : m[n]));
    }
    return text;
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
    if (s < 60) return OB.t('{n}s ago').replace('{n}', s);
    if (s < 3600) return OB.t('{n}m ago').replace('{n}', Math.round(s / 60));
    if (s < 86400) return OB.t('{n}h ago').replace('{n}', Math.round(s / 3600));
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
    const map = { queued: 'secondary', running: 'primary', done: 'success', failed: 'danger', cancelled: 'warning', paused: 'warning' };
    return `<span class="badge text-bg-${map[s] || 'secondary'}">${OB.esc(OB.t(s))}</span>${s === 'running' ? ' <span class="spinner-border spinner-border-sm align-middle"></span>' : ''}`;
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
  OB.fail = (e) => OB.toast(OB.tx(e && e.message ? e.message : String(e)), 'danger');

  let modal;
  OB.modal = function (title, html) {
    document.getElementById('ob-modal-title').textContent = title;
    const body = document.getElementById('ob-modal-body');
    body.innerHTML = html;
    modal = modal || new bootstrap.Modal(document.getElementById('ob-modal'));
    modal.show();
    return body;
  };

  // ------------------------------------------------------------------ code

  /** One line of code with the detected part marked and little before it, so that it shows in a narrow column. The server has hidden credentials. */
  OB.marked = function (text, part, severity) {
    const at = part ? String(text).indexOf(part) : -1;
    return at < 0 ? OB.esc(text) : `${at > 14 ? '…' + OB.esc(text.slice(at - 10, at)) : OB.esc(text.slice(0, at))}<mark class="cv-mark main s-${OB.esc(severity || 'info')}">${OB.esc(part)}</mark>${OB.esc(text.slice(at + part.length))}`;
  };

  /**
   * Shows code with the detected expressions marked and the rest of the file folded. {@code path} is an API path that returns rows;
   * {@code saved} is the excerpt kept with a finding, shown when the file is no longer loaded.
   */
  OB.codeView = async function (box, path, saved) {
    const STEP = 40, rows = new Map();
    let v, at = -1;
    try { v = path ? await OB.api(path) : null; } catch (e) { if (!saved) throw e; }
    if (!v) v = { ...saved, saved: true };
    v.rows.forEach((r) => rows.set(r.i, r));

    /** Where groups of highlighted lines begin, for the previous / next buttons. */
    const starts = (hits) => hits.map((h, k) => (h && !hits[k - 1] ? k : -1)).filter((k) => k >= 0);
    const fold = function (a, b, first, last) {
      if (b <= a) return '';
      const btn = (x, y, label) => `<button type="button" class="btn btn-sm btn-link p-0" data-cv-from="${x}" data-cv-to="${y}">${label}</button>`;
      const n = b - a, more = OB.t('{n} more lines').replace('{n}', STEP);
      return `<div class="cv-fold"><span>⋯ ${OB.t('{n} lines folded').replace('{n}', OB.fmt(n))}</span>${v.saved ? '' : n <= STEP * 1.5 ? btn(a, b, OB.t('Unfold'))
        : (first ? '' : btn(a, a + STEP, '↓ ' + more)) + (last ? '' : btn(b - STEP, b, '↑ ' + more)) + (n <= 500 ? btn(a, b, OB.t('Unfold all')) : '')}</div>`;
    };
    const line = function (r) {
      const main = r.p.find((p) => p.main), hit = main || r.p.find((p) => p.s);
      return `<div class="cv-row ${main ? 'main' : ''} ${hit ? 'hit s-' + OB.esc(hit.s) : ''}"><span>${r.n}${r.c ? ':' + r.c : ''}</span><code>${r.p.map((p) => (p.s
        ? `<mark class="cv-mark ${p.main ? 'main' : ''} s-${OB.esc(p.s)}">${OB.esc(p.t)}</mark>` : OB.esc(p.t))).join('') || ' '}</code></div>`
        + (r.notes || []).map((n) => `<div class="cv-note s-${OB.esc(n.severity)} ${n.main ? 'main' : ''}">${OB.sevBadge(n.severity)}<span>${OB.esc(OB.tx(n.title))}</span>${n.issue && !n.main
          ? `<button type="button" class="btn btn-sm btn-link p-0" data-cv-issue="${OB.esc(n.issue)}">${OB.t('Details')}</button>` : ''}</div>`).join('');
    };
    const draw = function () {
      const list = Array.from(rows.values()).sort((a, b) => a.i - b.i);
      const width = Math.max(4, ...list.map((r) => String(r.n).length + (r.c ? String(r.c).length + 1 : 0)));
      let html = '', next = 0;
      list.forEach((r) => { html += fold(next, r.i, next === 0, false) + line(r); next = r.i + 1; });
      html += fold(next, v.total, false, true);
      const first = list.find((r) => r.p.some((p) => p.main));
      box.innerHTML = `<div class="cv-head"><span class="mono">${OB.esc(v.name)}${first ? ':' + first.n : ''}</span>
          <span class="ms-auto text-nowrap">${v.saved ? '' : v.found ? OB.t(first ? '{n} detection(s) in this file' : '{n} detection(s)').replace('{n}', OB.fmt(v.found)) : first ? '' : OB.t('Nothing was detected here.')}</span>
          ${starts(list.map((r) => r.p.some((p) => p.s))).length > 1 ? `<span class="btn-group"><button type="button" class="btn btn-sm btn-outline-secondary py-0" data-cv-step="-1" title="${OB.t('Previous detection')}" aria-label="${OB.t('Previous detection')}">▲</button>
          <button type="button" class="btn btn-sm btn-outline-secondary py-0" data-cv-step="1" title="${OB.t('Next detection')}" aria-label="${OB.t('Next detection')}">▼</button></span>` : ''}</div>
        ${v.saved ? `<div class="small text-body-secondary mb-1">${OB.t('The file has changed or is no longer loaded. This is the code at the time of the detection.')}</div>` : ''}
        <div class="code-view" style="--cv-n:${width}ch">${html}</div>`;
    };
    draw();
    box.addEventListener('click', async (ev) => {
      const f = ev.target.closest('[data-cv-from]'), s = ev.target.closest('[data-cv-step]'), i = ev.target.closest('[data-cv-issue]');
      if (f) {
        try {
          const more = await OB.api(`${path}${path.includes('?') ? '&' : '?'}from=${f.dataset.cvFrom}&to=${f.dataset.cvTo}`);
          more.rows.forEach((r) => rows.set(r.i, r));
          draw();
        } catch (e) { OB.fail(e); }
      } else if (s) {
        const lines = OB.$$(box, '.cv-row'), to = starts(lines.map((r) => r.classList.contains('hit')));
        if (at < 0) at = to.findIndex((k) => lines[k].classList.contains('main'));
        at = (Math.max(at, s.dataset.cvStep < 0 ? 0 : -1) + Number(s.dataset.cvStep) + to.length) % to.length;
        lines.forEach((r, k) => r.classList.toggle('now', k === to[at]));
        lines[to[at]].scrollIntoView({ block: 'center' });
      } else if (i) OB.showIssue(i.dataset.cvIssue);
    });
  };

  /** Opens a file at a detection, a unit of it ({@code unit}), or the whole file folded to its detections. */
  OB.showCode = function (id, line, column, unit) {
    const body = OB.modal(OB.t(unit ? 'Code unit' : 'Code'), '<div data-cv></div>');
    const q = unit ? '?unit=' + encodeURIComponent(unit) : line ? `?line=${Number(line)}&column=${Number(column) || 1}` : '';
    OB.codeView(body.querySelector('[data-cv]'), `/api/code/files/${encodeURIComponent(id)}${q}`).catch((e) => { body.innerHTML = `<div class="alert alert-warning small mb-0">${OB.esc(OB.tx(e.message))}</div>`; });
  };

  /** The code a finding or recommendation rests on ({@code x} holds code_ref, code_view and issue). */
  OB.codeOf = function (box, x) {
    const ref = String(x.code_ref || '').split(':');
    const path = x.issue ? `/api/code/issues/${encodeURIComponent(x.issue)}/code` : ref[1] ? `/api/code/files/${encodeURIComponent(ref[0])}?line=${Number(ref[1])}&column=${Number(ref[2]) || 1}` : '';
    return OB.codeView(box, path, x.code_view).catch(() => { box.innerHTML = x.code ? OB.raw(x.code) : ''; });
  };

  const CODE_KEYS = ['code', 'code_file', 'code_line', 'code_ref', 'code_view', 'issue'];
  const EXTRA = { cwe: 'Weakness (CWE)', evidence_ref: 'Evidence reference', verified: 'Proven', impact: 'Impact', format: 'Format', origin: 'Origin', techs: 'Technologies', secret: 'HMAC secret', gadget: 'Gadget', verdict: 'Verdict',
    session: 'Session', kind: 'Kind', dbms: 'DBMS', reference: 'Reference', tags: 'Tags', templateId: 'Template', url: 'URL', seenOnEndpoints: 'Endpoints with it' };
  /** Finding details with its evidence, shared by scanner and AI results. */
  OB.showFinding = function (f, reportPath) {
    const x = f.extra || {}, coded = x.code_view || x.issue || x.code_ref || x.code;
    const extra = Object.entries(x).filter(([k, v]) => !CODE_KEYS.includes(k) && v !== null && v !== '').map(([k, v]) => `<dt>${OB.esc(OB.t(EXTRA[k] || k))}</dt><dd class="mono small">${OB.esc(OB.tx(v))}</dd>`).join('');
    const text = (s) => OB.esc(OB.tx(s)).replace(/\n/g, '<br>');
    const body = OB.modal(`${f.severity.toUpperCase()} · ${OB.tx(f.title)}`, `
      <dl class="kv mb-2">
        <dt>${OB.t('Check')}</dt><dd>${OB.esc(OB.tx(f.checkName))} <span class="text-body-secondary">(${OB.esc(OB.t(f.category))})</span> · ${OB.t('confidence')} <b>${OB.esc(OB.t(f.confidence))}</b></dd>
        ${f.url ? `<dt>URL</dt><dd class="mono small">${f.method ? OB.esc(f.method) + ' ' : ''}${OB.esc(f.url)}</dd>` : ''}
        ${f.location ? `<dt>${OB.t('Where')}</dt><dd class="mono small">${OB.esc(f.location)}</dd>` : ''}
        ${f.payload ? `<dt>${OB.t('Payload')}</dt><dd class="mono small">${OB.esc(f.payload)}</dd>` : ''}
        ${extra}</dl>
      ${coded ? `<div class="mb-3" data-cv></div>` : ''}
      ${f.detail ? `<div class="mb-2">${text(f.detail)}</div>` : ''}
      ${f.evidence ? `<div class="form-label">${OB.t('Evidence')}</div>${OB.raw(OB.tx(f.evidence))}` : ''}
      ${f.remediation ? `<div class="alert alert-secondary small mt-2 mb-2"><b>${OB.t('Remediation')}:</b> ${text(f.remediation)}</div>` : ''}
      ${f.endpointId ? `<div class="d-flex gap-2 mb-2"><button class="btn btn-sm btn-outline-secondary" id="sf-ep">${OB.t('Open endpoint')}</button>
        <button class="btn btn-sm btn-outline-secondary" id="sf-fuzz">${OB.t('Fuzz this endpoint')}</button></div>` : ''}
      ${f.request || f.response ? OB.reqResp(f.request || '', f.response || '') : ''}
      ${reportPath ? OB.reportButtons(reportPath) : ''}`);
    if (coded) OB.codeOf(body.querySelector('[data-cv]'), x);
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
        ${s.code ? `<button type="button" class="btn btn-sm btn-outline-secondary" data-sg-code>${OB.t('Show the code')}</button>` : ''}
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
      } else if (t.closest('[data-sg-code]')) {
        OB.codeOf(OB.modal(s.title, '<div data-cv></div>').querySelector('[data-cv]'), s.code);
      } else if (t.closest('[data-sg-ai]')) {
        OB.go('ai', { mode: 'test', ids: [s.endpointId], goal: [s.title, s.why, s.tactic, s.expected].filter(Boolean).join('\n') });
      }
    } catch (e) { OB.fail(e); }
    return true;
  };

  /** Request/response side by side. */
  OB.reqResp = (req, resp) => `<div class="row g-2"><div class="col-lg-6"><div class="form-label">${OB.t('Request')}</div>${OB.raw(req, 'tall')}</div>
      <div class="col-lg-6"><div class="form-label">${OB.t('Response')}</div>${OB.raw(resp, 'tall')}</div></div>`;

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
    try { await navigator.clipboard.writeText(text); OB.toast(OB.t('{what} copied').replace('{what}', what || OB.t('Text')), 'success'); } catch (e) { OB.toast(OB.t('Clipboard unavailable — select and copy manually'), 'warning'); }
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

  /** Lets {@code fn} run once at a time: calls that come in while it runs are answered by one more run. */
  OB.single = function (fn) {
    let now = null, next = null;
    return function run() {
      if (!now) { now = fn().finally(() => { now = null; }); return now; }
      if (!next) next = now.catch(() => {}).then(() => { next = null; return run(); });
      return next;
    };
  };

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
    document.querySelectorAll('.ob-sidebar [data-view]').forEach((a) => a.classList.toggle('active', a.dataset.view === resolved));
    // a container of its own, so that the listeners of a page end with it
    const root = document.createElement('div');
    document.getElementById('ob-view').replaceChildren(root);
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

  // ------------------------------------------------------------------ project

  /** The name of the project that exists before the operator makes one is translated. */
  OB.isDefaultProject = (name) => /^Default project( \(\d+\))?$/.test(name);
  OB.projectName = (name) => (OB.isDefaultProject(name) ? name.replace('Default project', OB.t('Default project')) : name);

  /** Pages remember entries and choices of the project they were opened with, so they all start anew. */
  OB.projectChanged = function (p) {
    localStorage.removeItem('ob.ai.goal');
    sessionStorage.setItem('ob.notice', OB.t('Project in use: {name}').replace('{name}', OB.projectName(p.name)));
    location.reload();
  };

  let project = null;
  function showProject(p) {
    if (project && project.id !== p.id) { OB.projectChanged(p); return; }
    project = p;
    const el = document.getElementById('ob-project');
    el.textContent = OB.projectName(p.name);
    el.parentElement.title = OB.projectName(p.name);
    document.getElementById('ob-banner').innerHTML = p.error ? `<div class="alert alert-danger m-3 mb-0 py-2 small">${OB.esc(OB.tx(p.error))}</div>` : '';
  }

  /**
   * A list of results that never forgets: the newest ones are shown, older ones on request. {@code focus} is the id of a result
   * that has to be among them. {@code key} is the data attribute of a card that holds its id.
   */
  OB.history = function (path, focus, key) {
    const PAGE = 20;
    let limit = PAGE, older = false, find = focus;
    return {
      get focus() { return focus; },
      async load() {
        if (find) {
          const at = (await OB.api(path)).findIndex((x) => x.id === find);
          if (at < 0) OB.toast(OB.t('This result was deleted.'), 'warning');
          limit = Math.max(limit, at + 1);
          find = null;
        }
        const l = await OB.api(`${path}?limit=${limit + 1}`);
        older = l.length > limit;
        return l.filter((x, i) => i < limit || x.status === 'running' || x.status === 'queued');
      },
      /** Offers the older ones below the cards, and shows the wanted result once. */
      done(box, refresh) {
        let b = box.querySelector('[data-older]');
        if (!older) { if (b) b.remove(); } else if (!b) {
          b = OB.el(`<button type="button" class="btn btn-sm btn-outline-secondary w-100 mt-3" data-older>${OB.t('Show older results')}</button>`);
          b.addEventListener('click', () => { limit += PAGE; b.disabled = true; refresh().catch(OB.fail).finally(() => { b.disabled = false; }); });
        }
        if (older) box.appendChild(b);
        const el = focus && box.querySelector(`[${key}="${CSS.escape(focus)}"]`);
        if (el) { box.scrollTop += el.getBoundingClientRect().top - box.getBoundingClientRect().top - 12; el.classList.add('found'); }
        focus = null;
      },
    };
  };
  OB.deleteButton = (id) => `<button type="button" class="btn btn-sm btn-outline-secondary" data-delete="${OB.esc(id)}">${OB.t('Delete')}</button>`;
  /** Deletes one result ({@code path} with its id) or all finished ones; true when it was done. */
  OB.deleteResult = async function (path) {
    if (!confirm(OB.t('Delete this result? This cannot be undone.'))) return false;
    try { await OB.api(path, { method: 'DELETE' }); return true; } catch (e) { OB.fail(e); return false; }
  };
  OB.deleteFinished = async function (path) {
    if (!confirm(OB.t('Delete all finished results of this list from the project? This cannot be undone.'))) return false;
    try {
      const r = await OB.post(path);
      OB.toast(OB.t('{n} result(s) deleted').replace('{n}', OB.fmt(r.deleted)), 'success');
      return true;
    } catch (e) { OB.fail(e); return false; }
  };

  let lastVersion = null;
  async function pollStats() {
    try {
      const s = await OB.api('/api/stats');
      showProject(s.project);
      document.getElementById('ob-live').innerHTML = `<span class="text-success">●</span> ${OB.t('live')} · ${OB.fmt(s.endpoints)} ${OB.t('endpoints')}`;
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

  OB.pollStats = pollStats;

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
    const notice = sessionStorage.getItem('ob.notice');
    sessionStorage.removeItem('ob.notice');
    if (notice) OB.toast(notice, 'success');
    pollStats();
    setInterval(pollStats, 2000);
  };
})();
