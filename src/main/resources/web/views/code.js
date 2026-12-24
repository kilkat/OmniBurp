/* Code audit: code collected from traffic, cut into units that the AI audits one by one, and the vulnerabilities it saved. */
(function () {
  'use strict';
  const OB = window.OB;
  const SEVS = ['critical', 'high', 'medium', 'low', 'info'];
  const STATUS = { open: 'Unverified', verified: 'Verified', 'false-positive': 'False positive', fixed: 'Fixed' };
  const STATUS_CLS = { open: 'secondary', verified: 'danger', 'false-positive': 'light', fixed: 'success' };
  const VERDICT = { vulnerable: ['danger', 'Vulnerable'], clean: ['success', 'No issue'], unclear: ['warning', 'Unclear'], library: ['secondary', 'Library'] };
  const LEADS = { sast: 'Analyzer result', secret: 'Secret', sink: 'Dangerous use', message: 'postMessage', danger: 'Risky pattern', access: 'Access control', comment: 'Comment', host: 'Host' };
  const TABS = [['issues', 'Vulnerabilities'], ['units', 'Code units'], ['routes', 'Routes in code'], ['leads', 'Leads'], ['files', 'Files'], ['engine', 'Static analysis']];
  let root = null, poll = null, code = null, audit = null, sast = null, seen = '', tab = 'issues';
  const picked = new Set();   // units chosen for an audit of their own
  const filter = { status: 'active', q: '', kind: '', unseen: true, verdict: '' };

  const short = (f) => OB.esc(String(f).replace(/^https?:\/\/[^/]+/, '').replace(/^[^→]*→\s*/, '') || f);
  const verdict = (v) => (v ? `<span class="badge text-bg-${VERDICT[v][0]}">${OB.t(VERDICT[v][1])}</span>` : `<span class="text-body-secondary small">${OB.t('not audited yet')}</span>`);
  const status = (s) => `<span class="badge text-bg-${STATUS_CLS[s] || 'secondary'}">${OB.t(STATUS[s] || s)}</span>`;
  const where = (id, line, col) => `data-code="${OB.esc(id)}:${line || 1}:${col || 1}"`;

  // ------------------------------------------------------------------ test example

  /** How to test an issue: packets that can be sent as they are, or what to open in a browser. */
  function exampleHtml(x, repeater) {
    if (!x) return '';
    const copy = (k, t) => `<button type="button" class="btn btn-sm btn-outline-secondary py-0" data-x="${k}">${OB.t(t)}</button>`;
    const many = x.requests.length > 1;
    const steps = x.requests.map((r, n) => {
      const name = r.label || (x.derived && many ? OB.t(n ? 'With the payload' : 'The captured request, to compare with') : OB.t(r.message !== undefined ? 'WebSocket message' : 'Request'));
      return `<div class="example"><div class="d-flex gap-2 align-items-center flex-wrap mb-1"><b class="small">${many ? n + 1 + '. ' : ''}${OB.esc(name)}</b><span class="ms-auto d-flex gap-1 flex-wrap">
          ${r.raw === undefined ? copy('message:' + n, 'Copy message') : (repeater ? copy('repeater:' + n, 'Send to Repeater') : '') + copy('raw:' + n, 'Copy request') + copy('curl:' + n, 'Copy as curl')}</span></div>
        ${r.raw === undefined ? `<div class="small mono text-body-secondary">${OB.esc(r.url)}</div>${OB.raw(r.message)}` : OB.raw(r.raw)}
        ${r.incomplete ? `<div class="small text-warning-emphasis">${OB.t('Replace TARGET and every <secret-…> with real values first; nothing captured supplies them.').replace(/</g, '&lt;')}</div>` : ''}</div>`;
    }).join('');
    return `<div class="border rounded p-2 mb-2"><div class="form-label">${OB.t('Test example')}</div>
      ${x.requests.length ? `<div class="small text-body-secondary mb-2">${OB.t(repeater ? 'Send the packets in this order, for example from Burp Repeater. Cookies and headers come from the captured traffic. Nothing has been sent yet.' : 'Paste the packets into Burp Repeater and send them in this order, or run the curl command. Cookies and headers come from the captured traffic. Nothing has been sent yet.')}</div>` : ''}
      ${x.derived ? `<div class="small text-body-secondary mb-2">${OB.t('Put together from the payload and the captured request; check the place of the payload. A new audit writes a complete example.')}</div>` : ''}
      ${steps}
      ${x.url ? `<div class="example"><div class="d-flex gap-2 align-items-center mb-1"><b class="small">${OB.t('Open this address in a browser that is signed in to the target')}</b><span class="ms-auto">${copy('url', 'Copy')}</span></div>${OB.raw(x.url)}</div>` : ''}
      ${x.html ? `<div class="example"><div class="d-flex gap-2 align-items-center mb-1"><b class="small">${OB.t('Save as test.html, serve it from another address (python -m http.server) and open it in that browser')}</b><span class="ms-auto">${copy('html', 'Copy')}</span></div>${OB.raw(x.html)}</div>` : ''}
      ${x.expected ? `<div class="small"><b>${OB.t('What to expect')}:</b> ${OB.esc(x.expected).replace(/\n/g, '<br>')}</div>` : ''}</div>`;
  }

  // ------------------------------------------------------------------ issue

  /** A saved vulnerability with its code. Also opened from the AI view. */
  OB.showIssue = async function (id) {
    let i;
    try { i = await OB.api('/api/code/issues/' + id); } catch (e) { return OB.fail(e); }
    const row = (k, v, mono) => (v ? `<dt>${OB.t(k)}</dt><dd class="${mono ? 'mono small' : ''}">${OB.esc(v).replace(/\n/g, '<br>')}</dd>` : '');
    const body = OB.modal(`${i.severity.toUpperCase()} · ${i.title}`, `
      <div class="d-flex gap-2 align-items-center flex-wrap mb-2">${status(i.status)} ${i.vulnClass ? `<span class="chip m-0">${OB.esc(i.vulnClass)}</span>` : ''} ${i.cwe ? `<span class="chip m-0">${OB.esc(i.cwe)}</span>` : ''}
        <span class="small text-body-secondary ms-auto">${OB.esc(i.model || '')} · ${new Date(i.ts).toLocaleString()}</span></div>
      ${i.status === 'open' ? `<div class="alert alert-secondary small py-2">${OB.t('Found by reading the code; no request has proven it yet.')}</div>` : ''}
      <div class="mb-3" data-cv></div>
      <dl class="kv mb-2">${row('Data flow', i.flow, true)}${row('Details', i.detail)}${row('Impact', i.impact)}${row('Payload', i.payload, true)}${row('How to verify', i.test)}${row('Route', i.route, true)}${row('Note', i.note)}${row('Remediation', i.remediation)}</dl>
      ${exampleHtml(i.example, i.repeater)}
      ${i.request || i.response ? `<div class="mt-2">${OB.reqResp(i.request || '', i.response || '')}</div>` : ''}
      <div class="d-flex gap-2 mt-3 flex-wrap">
        ${i.fileId ? `<button class="btn btn-sm btn-outline-secondary" data-file="${OB.esc(i.fileId)}">${OB.t('All detections in this file')}</button>` : ''}
        ${i.endpointId ? `<button class="btn btn-sm btn-outline-secondary" data-go="${OB.esc(i.endpointId)}">${OB.t('Open endpoint')}</button>` : ''}
        ${Object.keys(STATUS).filter((s) => s !== i.status).map((s) => `<button class="btn btn-sm btn-outline-secondary" data-status="${s}">${OB.t('Mark as')}: ${OB.t(STATUS[s])}</button>`).join('')}
        <button class="btn btn-sm btn-outline-danger ms-auto" data-delete="1">${OB.t('Delete')}</button></div>
      ${OB.reportButtons('/api/code/issues/' + i.id + '/report')}`);
    OB.codeOf(body.querySelector('[data-cv]'), { issue: i.id, code_view: i.view, code: i.code });
    const close = () => bootstrap.Modal.getInstance(document.getElementById('ob-modal')).hide();
    const load = () => root && reload();
    body.onclick = async (ev) => {
      const c = ev.target.closest('[data-file]'), s = ev.target.closest('[data-status]'), g = ev.target.closest('[data-go]'), x = ev.target.closest('[data-x]');
      try {
        if (x) {
          const [k, n] = x.dataset.x.split(':'), q = i.example.requests[Number(n)];
          if (k === 'repeater') { await OB.post(`/api/code/issues/${i.id}/repeater`, { index: Number(n) }); OB.toast(OB.t('Opened in Repeater'), 'success'); }
          else OB.copy({ raw: q && q.raw, curl: q && q.curl, message: q && q.message, url: i.example.url, html: i.example.html }[k], OB.t({ raw: 'Request', curl: 'curl command', message: 'Message', url: 'Address', html: 'Page' }[k]));
        } else if (c) { body.onclick = null; OB.showCode(c.dataset.file); }
        else if (g) { close(); OB.go('endpoints', { id: g.dataset.go }); }
        else if (s) { await OB.post('/api/code/issues/' + i.id, { status: s.dataset.status }); close(); load(); }
        else if (ev.target.closest('[data-delete]') && confirm(OB.t('Delete this saved vulnerability? This cannot be undone.'))) { await OB.api('/api/code/issues/' + i.id, { method: 'DELETE' }); close(); load(); }
      } catch (e) { OB.fail(e); }
    };
  };

  // ------------------------------------------------------------------ tabs

  const table = (cols, rows) => `<table class="table table-sm table-hover table-clickable" style="table-layout:fixed"><thead><tr>${cols.map(([t, w]) => `<th${w ? ` style="width:${w}"` : ''}>${t[0] === '<' ? t : OB.t(t)}</th>`).join('')}</tr></thead><tbody>${rows}</tbody></table>`;
  const has = (...v) => !filter.q || v.join(' ').toLowerCase().includes(filter.q);

  const VIEWS = {
    issues() {
      const l = audit.issues.filter((i) => (filter.status === 'all' || (filter.status === 'active' ? i.status === 'open' || i.status === 'verified' : i.status === filter.status)) && has(i.title, i.file, i.vulnClass, i.severity))
        .sort((a, b) => SEVS.indexOf(a.severity) - SEVS.indexOf(b.severity) || (a.status === 'verified' ? -1 : 0) - (b.status === 'verified' ? -1 : 0));
      const sel = `<select class="form-select form-select-sm" style="width:auto" data-f="status" aria-label="${OB.t('Status')}">${[['active', 'Unverified and verified'], ['all', 'All'], ...Object.entries(STATUS)].map(([k, t]) => `<option value="${k}" ${filter.status === k ? 'selected' : ''}>${OB.t(t)}</option>`).join('')}</select>`;
      return [sel + (audit.issues.length ? `<a class="btn btn-sm btn-outline-secondary" href="${OB.withToken('/api/code/report?download=1&lang=' + OB.lang)}">${OB.t('Download report')}</a>` : ''),
        l.length ? table([['Severity', '78px'], ['Vulnerability'], ['Code', '34%'], ['Status', '110px']], l.map((i) => `<tr data-issue="${OB.esc(i.id)}"><td>${OB.sevBadge(i.severity)}</td>
          <td class="ellip" title="${OB.esc(i.title)}">${OB.esc(i.title)} <span class="conf">${OB.esc(i.vulnClass || '')}</span></td><td class="ellip mono small" title="${OB.esc(i.file)}:${i.line}">${short(i.file)}:${i.line}</td><td>${status(i.status)}</td></tr>`).join(''))
          : OB.empty(audit.issues.length ? OB.t('Nothing matches the filter.') : OB.t('No vulnerability saved yet. Start an audit: the AI reads the collected code unit by unit and saves what it finds here.'))];
    },
    units() {
      const l = audit.units.filter((u) => (!filter.verdict || (filter.verdict === 'open' ? !u.verdict : u.verdict === filter.verdict)) && has(u.file, u.name, u.note));
      const sel = `<select class="form-select form-select-sm" style="width:auto" data-f="verdict" aria-label="${OB.t('Result')}">${[['', 'All'], ['open', 'not audited yet'], ...Object.entries(VERDICT).map(([k, v]) => [k, v[1]])].map(([k, t]) => `<option value="${k}" ${filter.verdict === k ? 'selected' : ''}>${OB.t(t)}</option>`).join('')}</select>`;
      const some = l.slice(0, 500), box = (attr, on) => `<input class="form-check-input" type="checkbox" ${attr} ${on ? 'checked' : ''} aria-label="${OB.t('Select')}">`;
      const tools = picked.size ? `<button class="btn btn-sm btn-accent" data-audit-picked="1">${OB.t('Audit {n} selected unit(s)').replace('{n}', OB.fmt(picked.size))}</button><button class="btn btn-sm btn-link p-0" data-unpick="1">${OB.t('clear')}</button>` : `<span class="small text-body-secondary">${OB.t('Tick units to audit only those.')}</span>`;
      return [sel + tools, l.length ? table([[box('data-pick-all="1"', some.every((u) => picked.has(u.id))), '34px'], ['Unit'], ['File', '32%'], ['Result', '120px'], ['Note', '26%']], some.map((u) => `<tr data-file="${OB.esc(u.fileId)}" data-unit="${OB.esc(u.id)}"><td>${box(`data-pick="${OB.esc(u.id)}"`, picked.has(u.id))}</td><td class="ellip mono small" title="${OB.esc(u.name)}">${OB.esc(u.name)}</td>
        <td class="ellip mono small" title="${OB.esc(u.file)}">${short(u.file)}:${u.line}</td><td>${verdict(u.verdict)}</td><td class="ellip small" title="${OB.esc(u.note || '')}">${OB.esc(u.note || '')}</td></tr>`).join('')) + more(l.length, 500) : OB.empty(OB.t('Nothing matches the filter.'))];
    },
    routes() {
      const l = code.routes.filter((r) => (!filter.unseen || !r.seen) && has(r.path, r.method, r.origin));
      return [`<div class="form-check form-switch m-0"><input class="form-check-input" type="checkbox" id="cd-unseen" data-f="unseen" ${filter.unseen ? 'checked' : ''}><label class="form-check-label small" for="cd-unseen">${OB.t('Only routes that never appeared in traffic')}</label></div>`,
        l.length ? table([['Method', '76px'], ['Path'], ['Parameters', '20%'], ['Code', '26%'], ['', '150px']], l.slice(0, 500).map((r) => {
          const h = r.at[0], i = code.routes.indexOf(r);
          return `<tr ${h ? where(h.fileId, h.line, h.column) : ''}><td>${r.method ? OB.methodBadge(r.method) : '<span class="small text-body-secondary">?</span>'}</td><td class="ellip mono small" title="${OB.esc((r.origin || '') + r.path)}">${OB.esc(r.path)}</td>
            <td class="ellip mono small">${OB.esc((r.params || []).join(', '))}</td><td class="ellip mono small">${h ? short(h.file) + ':' + h.line : ''}</td>
            <td class="text-end text-nowrap">${r.endpointId ? `<button class="btn btn-sm btn-link p-0" data-go="${OB.esc(r.endpointId)}">${OB.t('Open')}</button> <button class="btn btn-sm btn-outline-secondary py-0" data-audit-api="${OB.esc(r.endpointId)}" title="${OB.t('Audit the code of this API')}">${OB.t('Audit')}</button>` : r.origin ? `<button class="btn btn-sm btn-outline-secondary py-0" data-probe="${i}">${OB.t('Probe')}</button>` : ''}</td></tr>`;
        }).join('')) + more(l.length, 500) : OB.empty(OB.t('No route found in the collected code.'))];
    },
    leads() {
      const kinds = Object.keys(LEADS).filter((k) => code.totals[k]);
      const l = code.hits.filter((h) => (!filter.kind || h.type === filter.kind) && has(h.title, OB.tx(h.title), h.value, h.snippet, h.file));
      return [`<select class="form-select form-select-sm" style="width:auto" data-f="kind" aria-label="${OB.t('Type')}"><option value="">${OB.t('All')}</option>${kinds.map((k) => `<option value="${k}" ${filter.kind === k ? 'selected' : ''}>${OB.t(LEADS[k])} (${code.totals[k]})</option>`).join('')}</select>
        <span class="small text-body-secondary">${OB.t('Pattern matches, not findings. The AI gets them as hints.')}</span>`,
        l.length ? table([['Severity', '78px'], ['Lead', '30%'], ['Text'], ['Code', '26%']], l.slice(0, 500).map((h) => `<tr ${where(h.fileId, h.line, h.column)}><td>${OB.sevBadge(h.severity)}</td><td class="ellip" title="${OB.esc(OB.tx(h.title))}">${OB.esc(OB.tx(h.title))}</td>
          <td class="ellip mono small" title="${OB.esc(h.snippet || h.value || '')}">${OB.marked(h.snippet || h.value || '', h.match, h.severity)}</td><td class="ellip mono small">${short(h.file)}:${h.line}</td></tr>`).join('')) + more(l.length, 500) : OB.empty(OB.t('Nothing matches the filter.'))];
    },
    files() {
      const l = code.files.filter((f) => has(f.name, f.lang));
      return [`<button class="btn btn-sm btn-outline-secondary" data-search="1">${OB.t('Search in code')}</button>`, l.length ? table([['File'], ['Language', '90px'], ['Size', '90px'], ['', '100px']], l.slice(0, 500).map((f) => `<tr data-file="${OB.esc(f.id)}"><td class="ellip mono small" title="${OB.esc(f.name)}">${OB.esc(f.name)}</td><td class="small">${OB.esc(f.lang)}</td>
        <td class="small">${OB.fmt(Math.ceil(f.size / 1024))} KB</td><td class="text-end">${f.library ? `<span class="badge text-bg-secondary">${OB.t('Library')}</span>` : audit.units.some((u) => u.fileId === f.id) ? `<button class="btn btn-sm btn-outline-secondary py-0" data-audit-file="${OB.esc(f.id)}" title="${OB.t('Audit only this file')}">${OB.t('Audit')}</button>` : ''}</td></tr>`).join('')) + more(l.length, 500) : OB.empty(OB.t('Nothing matches the filter.'))];
    },
    engine() {
      const r = sast.run, names = { codeql: 'CodeQL', semgrep: 'Semgrep' };
      return ['', `<p class="small">${OB.t('CodeQL follows data through functions and files. Its results are attached to the code units, so the AI checks each of them during the audit.')}</p>
        <div class="d-flex gap-2 flex-wrap mb-3">${sast.engines.map((e, i) => `<button class="btn btn-sm ${i ? 'btn-outline-secondary' : 'btn-accent'}" data-sast="${e}" ${r && r.status === 'running' ? 'disabled' : ''}>${OB.t('Analyze with {e}').replace('{e}', names[e])}</button>`).join('')}
          ${sast.engines.includes('codeql') ? '' : `<a class="btn btn-sm btn-accent" href="#/settings">${OB.t('Install CodeQL in Settings')}</a>`}
          <label class="btn btn-sm btn-outline-secondary mb-0">${OB.t('Import a SARIF file')}<input type="file" accept=".sarif,.json" id="cd-sarif" hidden></label></div>
        ${r ? `<div class="small mb-1"><b>${names[r.engine] || OB.esc(r.engine)}</b> ${OB.jobBadge(r.status)} ${OB.fmt(r.files)} ${OB.t('files')} · ${OB.fmt(r.results)} ${OB.t('results')} · ${OB.dur(r.startedAt, r.finishedAt)}
          ${r.status === 'running' ? `<button class="btn btn-sm btn-outline-danger py-0" data-sast-stop="1">${OB.t('Stop')}</button>` : ''}</div>
          ${r.error ? `<div class="alert alert-danger small py-2">${OB.esc(r.error)}</div>` : ''}${(r.log || []).length ? OB.raw(r.log.join('\n')) : ''}` : ''}`];
    },
  };
  const more = (n, max) => (n > max ? `<div class="small text-body-secondary p-2">${OB.t('{n} more; narrow the search to see them.').replace('{n}', OB.fmt(n - max))}</div>` : '');

  function render() {
    if (!root || !code) return;
    const n = { issues: audit.issues.filter((i) => i.status === 'open' || i.status === 'verified').length, units: audit.total, routes: code.routes.length, leads: code.hits.length, files: code.files.length, engine: '' };
    OB.$(root, '#cd-tabs').innerHTML = TABS.map(([k, t]) => `<li class="nav-item"><button type="button" class="nav-link ${k === tab ? 'active' : ''}" data-tab="${k}">${OB.t(t)}${n[k] === '' ? '' : ` (${OB.fmt(n[k])})`}</button></li>`).join('');
    const [tools, html] = VIEWS[tab]();
    OB.$(root, '#cd-tools').innerHTML = tools;
    OB.$(root, '#cd-q').hidden = tab === 'engine';
    const box = OB.$(root, '#cd-list'), top = box.scrollTop;
    box.innerHTML = html;
    box.scrollTop = top;

    const pct = audit.total ? Math.round(100 * audit.audited / audit.total) : 0, v = audit.verdicts, left = audit.total - audit.audited;
    const skipped = Object.entries(audit.skipped).map(([k, c]) => `${OB.t('skip.' + k) === 'skip.' + k ? k : OB.t('skip.' + k)} ${OB.fmt(c)}`).join(', ');
    OB.$(root, '#cd-progress').innerHTML = `<div class="d-flex gap-3 align-items-center flex-wrap">
        <div class="flex-grow-1" style="flex-basis:200px;min-width:0"><div class="d-flex justify-content-between small mb-1"><b>${OB.t('{a} of {b} code units audited').replace('{a}', OB.fmt(audit.audited)).replace('{b}', OB.fmt(audit.total))}</b><span>${pct}%</span></div>
          <div class="progress" role="progressbar" aria-valuenow="${pct}" aria-valuemin="0" aria-valuemax="100" style="height:8px"><div class="progress-bar" style="width:${pct}%"></div></div>
          <div class="small text-body-secondary mt-1">${Object.keys(VERDICT).filter((k) => v[k]).map((k) => `${OB.t(VERDICT[k][1])} ${OB.fmt(v[k])}`).concat(skipped ? [`${OB.t('Left out:')} ${OB.esc(skipped)}`] : []).join(' · ')}</div></div>
        <button class="btn btn-accent" id="cd-audit" ${audit.total ? '' : 'disabled'}>${left ? OB.t('Audit {n} unit(s) with AI').replace('{n}', OB.fmt(left)) : OB.t('Audit again with AI')}</button></div>
      ${code.busy ? `<div class="small text-body-secondary mt-2"><span class="spinner-border spinner-border-sm"></span> ${OB.t('Reading code…')}</div>` : ''}
      ${code.missing ? `<div class="small mt-2">${OB.t('{n} script(s) or source map(s) are referenced but were never loaded.').replace('{n}', OB.fmt(code.missing))} <button class="btn btn-sm btn-outline-secondary py-0" id="cd-fetch">${OB.t('Fetch them')}</button></div>` : ''}
      ${code.folder ? `<div class="small mt-2">${OB.t('Source folder')}: <span class="mono">${OB.esc(code.folder.path)}</span>${code.folder.skippedSecret ? ` · ${OB.t('{n} credential file(s) left out').replace('{n}', code.folder.skippedSecret)}` : ''} <button class="btn btn-sm btn-link p-0" id="cd-unfolder">${OB.t('Remove')}</button></div>` : ''}`;
  }

  async function reload() {
    const [c, a, s] = await Promise.all([OB.api('/api/code'), OB.api('/api/code/audit'), OB.api('/api/code/sast')]);
    if (!root) return;
    code = c; audit = a; sast = s;
    const known = new Set(a.units.map((u) => u.id));
    picked.forEach((id) => { if (!known.has(id)) picked.delete(id); });
    render();
  }

  async function tick() {
    const v = await OB.api('/api/code/version'), running = sast && sast.run && sast.run.status === 'running';
    const now = `${v.code}|${v.audits}|${v.busy}`;
    if (!root || (now === seen && !running)) return;
    seen = now;
    await reload();
  }

  // ------------------------------------------------------------------ actions

  async function probe(r) {
    const method = r.method || 'GET';
    if (!['GET', 'HEAD', 'OPTIONS'].includes(method) && !confirm(OB.t('Send a {m} request to {p}? It may change data on the target.').replace('{m}', method).replace('{p}', r.path))) return;
    try {
      const p = await OB.post('/api/code/probe', { origin: r.origin, path: r.path, method });
      const text = { exists: 'The route exists.', missing: 'The route does not exist.', 'same-as-unknown': 'The answer is the same as for a made-up path, so the route probably does not exist.' }[p.verdict] || p.verdict;
      const body = OB.modal(`${method} ${r.path}`, `<div class="mb-2">${OB.statusBadge(p.status)} ${OB.t(text)}</div>${p.endpointId ? `<button class="btn btn-sm btn-accent mb-2" id="cd-open">${OB.t('Open endpoint')}</button>` : ''}${OB.reqResp(p.request, p.response)}`);
      const b = body.querySelector('#cd-open');
      if (b) b.addEventListener('click', () => { bootstrap.Modal.getInstance(document.getElementById('ob-modal')).hide(); OB.go('endpoints', { id: p.endpointId }); });
      reload();
    } catch (e) { OB.fail(e); }
  }

  function folderModal() {
    const body = OB.modal(OB.t('Add source code'), `<label class="form-label" for="cd-path">${OB.t('Folder on this computer')}</label>
      <div class="d-flex gap-2"><input class="form-control mono" id="cd-path" placeholder="C:\\src\\shop" value="${OB.esc(code && code.folder ? code.folder.path : '')}"><button class="btn btn-accent" id="cd-load">${OB.t('Load')}</button></div>
      <div class="small text-body-secondary mt-2">${OB.t('For source code you hold, such as an open source target. Credential files are left out, and the AI only sees this code when you allow it in the run.')}</div>`);
    body.querySelector('#cd-load').addEventListener('click', async () => {
      try { await OB.post('/api/code/folder', { path: body.querySelector('#cd-path').value.trim() }); bootstrap.Modal.getInstance(document.getElementById('ob-modal')).hide(); reload(); } catch (e) { OB.fail(e); }
    });
  }

  function searchModal() {
    const body = OB.modal(OB.t('Search in code'), `<div class="d-flex gap-2 mb-2"><input class="form-control mono" id="cd-s" aria-label="${OB.t('Search in code')}"><div class="form-check d-flex align-items-center gap-1 text-nowrap"><input class="form-check-input" type="checkbox" id="cd-re"><label for="cd-re" class="small">${OB.t('Regular expression')}</label></div><button class="btn btn-accent" id="cd-go">${OB.t('Search')}</button></div><div id="cd-found"></div>`);
    const go = async () => {
      try {
        const l = await OB.api(`/api/code/search?q=${encodeURIComponent(body.querySelector('#cd-s').value)}${body.querySelector('#cd-re').checked ? '&regex=1' : ''}`);
        body.querySelector('#cd-found').innerHTML = l.length ? l.map((h) => `<a href="#" class="d-block mb-2 text-decoration-none" ${where(h.file_id, h.line, h.column)}><span class="small mono">${short(h.file)}:${h.line}</span><br><code class="small">${OB.esc(h.text)}</code></a>`).join('') : OB.empty(OB.t('Nothing found.'));
      } catch (e) { OB.fail(e); }
    };
    body.querySelector('#cd-go').addEventListener('click', go);
    body.querySelector('#cd-s').addEventListener('keydown', (ev) => { if (ev.key === 'Enter') go(); });
    body.querySelector('#cd-found').addEventListener('click', (ev) => {
      const c = ev.target.closest('[data-code]');
      if (c) { ev.preventDefault(); OB.showCode(...c.dataset.code.split(':')); }
    });
  }

  /** Opens the audit form for a part of the code; again when all of it has a result. */
  function auditOnly(scope) {
    const l = scope.unitIds ? audit.units.filter((u) => scope.unitIds.includes(u.id)) : scope.fileIds ? audit.units.filter((u) => scope.fileIds.includes(u.fileId)) : [];
    OB.go('ai', { mode: 'audit', scope, again: l.length > 0 && l.every((u) => u.verdict) });
  }

  async function click(ev) {
    const on = (s) => ev.target.closest(s);
    let b;
    try {
      if ((b = on('[data-tab]'))) { tab = b.dataset.tab; OB.$(root, '#cd-list').scrollTop = 0; render(); }
      else if ((b = on('[data-probe]'))) await probe(code.routes[Number(b.dataset.probe)]);
      else if ((b = on('[data-pick]'))) { if (b.checked) picked.add(b.dataset.pick); else picked.delete(b.dataset.pick); render(); }
      else if ((b = on('[data-pick-all]'))) { OB.$$(root, '[data-pick]').forEach((x) => { if (b.checked) picked.add(x.dataset.pick); else picked.delete(x.dataset.pick); }); render(); }
      else if (on('td') && on('td').querySelector('[data-pick]')) on('td').querySelector('[data-pick]').click();
      else if (on('[data-unpick]')) { picked.clear(); render(); }
      else if (on('[data-audit-picked]')) auditOnly({ unitIds: Array.from(picked) });
      else if ((b = on('[data-audit-api]'))) auditOnly({ endpointIds: [b.dataset.auditApi] });
      else if ((b = on('[data-audit-file]'))) auditOnly({ fileIds: [b.dataset.auditFile] });
      else if ((b = on('[data-go]'))) OB.go('endpoints', { id: b.dataset.go });
      else if ((b = on('[data-sast-stop]'))) { await OB.post('/api/code/sast/cancel'); reload(); }
      else if ((b = on('[data-sast]'))) { await OB.post('/api/code/sast', { engine: b.dataset.sast }); reload(); }
      else if (on('[data-search]')) searchModal();
      else if (on('#cd-audit')) OB.go('ai', { mode: 'audit', again: audit.audited >= audit.total });
      else if (on('#cd-folder')) folderModal();
      else if (on('#cd-unfolder')) { await OB.post('/api/code/folder', { path: '' }); reload(); }
      else if ((b = on('#cd-fetch'))) {
        b.disabled = true;
        const r = await OB.post('/api/code/fetch');
        OB.toast(OB.t('{a} of {b} received').replace('{a}', r.received).replace('{b}', r.referenced), 'info');
        reload();
      } else if (on('#cd-clear')) {
        if (!confirm(OB.t('Delete all saved audit results and vulnerabilities? This cannot be undone.'))) return;
        await OB.post('/api/code/audit/clear');
        reload();
      } else if ((b = on('[data-issue]'))) OB.showIssue(b.dataset.issue);
      else if ((b = on('[data-unit]'))) OB.showCode(b.dataset.file, 0, 0, b.dataset.unit);
      else if ((b = on('[data-file]'))) OB.showCode(b.dataset.file);
      else if ((b = on('[data-code]'))) OB.showCode(...b.dataset.code.split(':'));
    } catch (e) { OB.fail(e); }
  }

  OB.register('code', {
    title: 'Code audit',
    async mount(el, state) {
      root = el;
      seen = '';
      if (state.tab) tab = state.tab;
      el.innerHTML = `
        <div class="ob-page-head"><div><h1>${OB.t('Code audit')}</h1><div class="sub">${OB.t('Code collected from in-scope traffic, without libraries. The AI audits it unit by unit; results are saved and survive a restart.')}</div></div>
          <div class="d-flex gap-2"><button class="btn btn-sm btn-outline-secondary" id="cd-folder">${OB.t('Add source code')}</button>
            <button class="btn btn-sm btn-outline-danger" id="cd-clear">${OB.t('Clear saved results')}</button></div></div>
        <div class="card mb-3"><div class="card-body" id="cd-progress">${OB.empty(OB.t('Loading…'))}</div></div>
        <div class="card"><div class="card-body">
          <ul class="nav nav-tabs mb-2" id="cd-tabs"></ul>
          <div class="d-flex gap-2 align-items-center flex-wrap mb-2"><input class="form-control form-control-sm" style="max-width:260px" id="cd-q" placeholder="${OB.t('Filter')}" aria-label="${OB.t('Filter')}" value="${OB.esc(filter.q)}"><div class="d-flex gap-2 align-items-center flex-wrap" id="cd-tools"></div></div>
          <div class="scroll-y" style="max-height:calc(100vh - 340px);min-height:240px" id="cd-list"></div></div></div>`;
      el.addEventListener('click', click);
      OB.$(el, '#cd-q').addEventListener('input', (ev) => { filter.q = ev.target.value.trim().toLowerCase(); render(); });
      el.addEventListener('change', async (ev) => {
        const f = ev.target.closest('[data-f]');
        if (f) { filter[f.dataset.f] = f.type === 'checkbox' ? f.checked : f.value; render(); }
        if (ev.target.id === 'cd-sarif' && ev.target.files[0]) {
          try { const r = await OB.post('/api/code/sast/import', { sarif: await ev.target.files[0].text() }); OB.toast(OB.t('{n} result(s) imported').replace('{n}', r.results), 'success'); reload(); } catch (e) { OB.fail(e); }
        }
      });
      poll = OB.poller(tick, 1500);
    },
    unmount() { if (poll) poll.stop(); poll = null; root = null; },
  });
})();
