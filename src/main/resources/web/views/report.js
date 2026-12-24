/* Assessment report: results of the scanner, the AI and the code audits as one document, for PDF, Word or HTML. */
(function () {
  'use strict';
  const OB = window.OB;
  const SEVS = ['critical', 'high', 'medium', 'low', 'info'];
  const SEV_NAME = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Info' };
  const SEV_MEANING = {
    critical: 'Full compromise of the server, of all accounts or of large amounts of data, without further conditions.',
    high: 'Access to data or functions of others, or execution in the server or its database.',
    medium: 'Real damage, but only under conditions such as a victim’s interaction or a certain configuration.',
    low: 'Little damage by itself; helps other attacks.',
    info: 'No direct risk. For reference.',
  };
  const STATE = { request: 'Confirmed with a request', code: 'Read in the code, not proven with a request', fixed: 'Fixed', 'false-positive': 'False positive' };
  const DETAILED = 3;   // places of one vulnerability that are shown with their exchange
  let root = null, data = null, timer = null, seq = 0, unsaved = false;

  // Who tests and what the report contains stay the same between projects. Client, title, assessment and choices belong to
  // the project and are kept with its results.
  let form = {};
  const EMPTY = { title: '', target: '', from: '', to: '', opinion: '', sites: null };
  const opts = Object.assign({ tester: '', min: 'low', unproven: true, exchange: true, code: true, endpoints: true }, OB.store.get('report', {}));

  async function save() {
    clearTimeout(timer);
    OB.store.set('report', opts);
    if (!unsaved) return;
    unsaved = false;
    try { await OB.post('/api/report/form', { projectId: data.projectId, form }); } catch (e) { OB.fail(e); }
  }

  // ------------------------------------------------------------------ selection

  const siteName = (s) => (!s ? OB.t('Other') : s.startsWith('folder:') ? `${OB.t('Local source')} (${s.slice(7)})` : s);
  const day = (ts) => { const d = new Date(ts); return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`; };
  const settled = (f) => f.state === 'false-positive' || f.state === 'fixed';
  const rank = (f) => SEVS.indexOf(f.severity);

  function sites() {
    const now = data.sites.filter((s) => s.current);
    return new Set((form.sites || (now.length ? now : data.sites).map((s) => s.name)).filter((s) => data.sites.some((x) => x.name === s)));
  }

  /** Results of the chosen targets with the operator's severity; {@code on}: whether they go into the report. */
  function results() {
    const at = sites();
    return data.findings.filter((f) => at.has(f.site) && !f.coveredBy).map((f) => {
      const r = { ...f, severity: form.sev[f.key] || f.severity };
      const ticked = form.off[f.key] === undefined ? !settled(f) : !form.off[f.key];
      r.shown = rank(r) <= SEVS.indexOf(opts.min) && (opts.unproven || f.state !== 'code');
      r.ticked = ticked;
      r.on = ticked && r.shown;
      return r;
    }).sort((a, b) => settled(a) - settled(b) || rank(a) - rank(b) || (a.state === 'code') - (b.state === 'code') || a.title.localeCompare(b.title));
  }

  /** One entry per vulnerability: the same scanner result at several places is one entry with a list of places. */
  function entries(list) {
    const m = new Map();
    list.forEach((f) => {
      const k = f.source === 'scan' ? [f.check, f.title, f.severity].join('\n') : f.key;
      if (m.has(k)) m.get(k).push(f); else m.set(k, [f]);
    });
    return Array.from(m.values()).map((l, i) => ({ no: 'V-' + String(i + 1).padStart(2, '0'), id: 'v' + (i + 1), title: OB.tx(l[0].title), severity: l[0].severity, list: l }));
  }

  /** The project or the chosen targets in a few words, for when the operator gave no name. */
  function targets() {
    if (!OB.isDefaultProject(data.project)) return data.project;
    const l = Array.from(sites()).map(siteName);
    return l.length > 2 ? T('{a} and {n} more', { a: l[0], n: l.length - 1 }) : l.join(', ') || '–';
  }

  function period() {
    const at = sites(), t = [];
    const add = (a, b) => { if (a) t.push(a); if (b) t.push(b); };
    const touches = (x) => !x.sites || x.sites.some((s) => at.has(s));
    data.scans.filter(touches).forEach((s) => add(s.startedAt, s.finishedAt));
    data.runs.filter(touches).forEach((s) => add(s.startedAt, s.finishedAt));
    data.fuzz.filter((f) => at.has(f.site)).forEach((s) => add(s.startedAt, s.finishedAt));
    data.endpoints.filter((e) => at.has(e.site)).forEach((e) => add(e.firstSeen, e.lastSeen));
    results().forEach((f) => add(f.ts));
    return t.length ? [day(Math.min(...t)), day(Math.max(...t))] : [day(Date.now()), day(Date.now())];
  }

  // ------------------------------------------------------------------ document

  const place = (f) => (f.url ? `${f.method ? f.method + ' ' : ''}${f.url}` : f.file ? `${f.file}:${f.line}` : f.location || siteName(f.site));
  const T = (s, v) => Object.entries(v || {}).reduce((a, [k, x]) => a.replace(`{${k}}`, x), OB.t(s));

  /** The assessment in words. Used until the operator writes their own. */
  function opinion(list, items) {
    if (!items.length) return T('No vulnerability to report was found in the tested scope. This does not prove that there is none.');
    const n = SEVS.map((s) => [s, items.filter((e) => e.severity === s).length]).filter(([, c]) => c);
    const open = items.filter((e) => e.list.every((f) => f.state === 'code')).length;
    const first = items.filter((e) => (e.severity === 'critical' || e.severity === 'high') && !e.list.every(settled)).slice(0, 5);
    return [T('{n} vulnerabilities were found: {list}.', { n: items.length, list: n.map(([s, c]) => `${OB.t(SEV_NAME[s])} ${c}`).join(', ') }),
      open ? T('{n} of them were read in the code and still have to be confirmed against the running application.', { n: open }) : '',
      first.length ? T('Fix these first: {list}.', { list: first.map((e) => `${e.no} ${e.title}`).join(', ') }) : ''].filter(Boolean).join(' ');
  }

  function detail(b, e) {
    const f = e.list[0], ai = f.source !== 'scan', many = e.list.length > 1;
    const text = (title, s) => { if (s) b.push({ type: 'h', level: 3, text: OB.t(title) }, { type: 'p', text: OB.tx(s), formatted: ai }); };
    const tools = Array.from(new Set(e.list.map((x) => (x.source === 'code' ? `${OB.t('AI code audit')} · ${x.tool}` : OB.tx(x.tool)))));
    b.push({ type: 'h', level: 2, id: e.id, text: `${e.no}  ${e.title}`, sev: e.severity, label: OB.t(SEV_NAME[e.severity]) });
    b.push({ type: 'kv', rows: [
      [OB.t('Place'), many ? T('{n} places, listed below', { n: e.list.length }) : { text: place(f), mono: true }],
      !many && f.location && f.url ? [OB.t('Parameter'), { text: f.location, mono: true }] : null,
      f.cwe ? [OB.t('Weakness'), f.cwe] : null,
      [OB.t('Confirmation'), `${OB.t(STATE[f.state])}${settled(f) ? '' : ` (${OB.t('confidence')}: ${OB.t(f.confidence)})`}`],
      [OB.t('Found by'), tools.join(', ')],
    ].filter(Boolean) });
    text('Description', f.detail);
    if (f.note) b.push({ type: 'p', text: f.note, formatted: true });
    text('Impact', f.impact);
    text('Data flow', f.flow);
    if (many) {
      b.push({ type: 'h', level: 3, text: OB.t('Affected places') }, { type: 'table', head: [OB.t('Place'), OB.t('Parameter')], widths: [70, 30],
        rows: e.list.map((x) => [{ text: place(x), mono: true }, { text: x.location || '–', mono: true }]) });
    }
    const code = opts.code && (f.rows || f.code);
    if (code) b.push({ type: 'h', level: 3, text: OB.t('Code') }, { type: 'code', label: `${f.file}:${f.line}`, sev: e.severity, ...(f.rows ? { rows: f.rows.map((r) => ({ i: r.i, n: r.n, p: r.p })) } : { text: f.code }) });
    const shown = e.list.filter((x) => x.payload || x.evidence || (opts.exchange && (x.request || x.response))).slice(0, DETAILED);
    if (shown.length) b.push({ type: 'h', level: 3, text: OB.t('Reproduction and evidence') });
    shown.forEach((x) => {
      if (many) b.push({ type: 'h', level: 4, text: place(x) + (x.location ? ` (${x.location})` : '') });
      if (many && x.detail && x.detail !== f.detail) b.push({ type: 'p', text: OB.tx(x.detail) });
      if (x.payload) b.push({ type: 'code', label: OB.t('Payload'), text: x.payload });
      if (opts.exchange && x.before) b.push({ type: 'code', label: OB.t('Messages sent first on the same connection'), text: x.before });
      if (opts.exchange && x.request) b.push({ type: 'code', label: OB.t('Request'), text: x.request });
      if (opts.exchange && x.response) b.push({ type: 'code', label: OB.t('Response'), text: x.response });
      if (x.evidence) b.push({ type: 'code', label: OB.t('Evidence'), text: OB.tx(x.evidence) });
    });
    if (many && e.list.length > shown.length && shown.length) b.push({ type: 'p', muted: true, text: T('Evidence is shown for {a} of {b} places.', { a: shown.length, b: e.list.length }) });
    if (f.state === 'code') text('How to verify', f.test);
    if (opts.exchange && f.example) example(b, f.example);
    text('Remediation', f.remediation);
  }

  /** The test of a vulnerability that was only read in the code. */
  function example(b, x) {
    b.push({ type: 'h', level: 3, text: OB.t('Test example') });
    x.requests.forEach((r, i) => b.push({ type: 'code', label: `${x.requests.length > 1 ? i + 1 + '. ' : ''}${r.label || OB.t(r.raw === undefined ? 'WebSocket message' : 'Request')}`, text: r.raw === undefined ? `${r.url}\n\n${r.message}` : r.raw }));
    if (x.url) b.push({ type: 'code', label: OB.t('Open this address in a browser that is signed in to the target'), text: x.url });
    if (x.html) b.push({ type: 'code', label: OB.t('Save as test.html, serve it from another address (python -m http.server) and open it in that browser'), text: x.html });
    if (x.expected) b.push({ type: 'p', text: `${OB.t('What to expect')}: ${x.expected}`, formatted: true });
  }

  /** What was tested with which result, including what was not tested. */
  function coverage(b) {
    const at = sites(), ids = new Set(data.endpoints.filter((e) => at.has(e.site)).map((e) => e.id)), all = results().filter((f) => f.ticked && !settled(f));
    const hidden = data.findings.filter((f) => at.has(f.site) && f.coveredBy && all.some((x) => x.key === f.coveredBy));
    const count = (l) => (l.length ? T('{n} found', { n: l.length }) : OB.t('Nothing found'));
    const rows = data.checks.map((c) => {
      const n = c.endpointIds.filter((i) => ids.has(i)).length, found = all.concat(hidden).filter((f) => f.source === 'scan' && f.check === c.id);
      const broken = c.states.some((s) => s === 'failed' || s === 'cancelled');
      return [OB.tx(c.name), c.engine === 'built-in' ? OB.t('built-in') : c.engine, n ? T('{n} endpoints', { n: OB.fmt(n) }) : '–',
        n ? count(found) + (broken ? ` (${OB.t('some runs did not finish')})` : '') : c.states.includes('failed') ? OB.t('Failed') : OB.t('Not tested')];
    });
    const fz = data.fuzz.filter((f) => at.has(f.site) && f.sent > 0), runs = data.runs.filter((r) => r.mode === 'test' && r.startedAt && (!r.sites || r.sites.some((s) => at.has(s))));
    const units = Array.from(at).reduce((a, s) => a + (data.audited[s] || 0), 0);
    rows.push([OB.t('Fuzzing'), 'OmniBurp / ffuf', fz.length ? T('{n} endpoints', { n: OB.fmt(new Set(fz.map((f) => f.endpointId)).size) }) : '–', fz.length ? T('{n} requests sent, results reviewed separately', { n: OB.fmt(fz.reduce((a, f) => a + f.sent, 0)) }) : OB.t('Not tested')]);
    rows.push([OB.t('AI test'), Array.from(new Set(runs.map((r) => r.name))).join(', ') || '–', runs.length ? T('{n} runs', { n: runs.length }) : '–', runs.length ? count(all.filter((f) => f.source === 'ai')) : OB.t('Not tested')]);
    rows.push([OB.t('AI code audit'), Array.from(new Set(all.filter((f) => f.source === 'code').map((f) => f.tool).filter(Boolean))).join(', ') || '–', units ? T('{n} code units', { n: OB.fmt(units) }) : '–', units ? count(all.filter((f) => f.source === 'code')) : OB.t('Not tested')]);
    b.push({ type: 'table', head: [OB.t('Item checked'), OB.t('Tool'), OB.t('Tested'), OB.t('Result')], widths: [32, 22, 18, 28], rows });
    b.push({ type: 'p', muted: true, text: OB.t('The numbers count places, so one vulnerability at three endpoints counts three times.') + (opts.min === 'info' ? '' : ' ' + T('Results below the severity “{s}” are counted here but not described in this report.', { s: OB.t(SEV_NAME[opts.min]) })) });
  }

  function build() {
    const at = sites(), list = results().filter((f) => f.on), items = entries(list), [a, z] = period();
    const from = form.from || a, to = form.to || z, title = form.title.trim() || OB.t('Security assessment report'), target = form.target.trim() || targets();
    const eps = data.endpoints.filter((e) => at.has(e.site) && e.kind !== 'static' && e.kind !== 'preflight');
    const b = [{ type: 'cover', kind: target, title, rows: [
      [OB.t('Target'), target], [OB.t('Period'), from === to ? from : `${from} ~ ${to}`], opts.tester.trim() ? [OB.t('Tested by'), opts.tester.trim()] : null, [OB.t('Date of the report'), day(Date.now())],
    ].filter(Boolean), note: OB.t('This document describes how to reproduce vulnerabilities. Share it only with those who need it.') }];

    b.push({ type: 'h', level: 1, text: '1. ' + OB.t('Summary') }, { type: 'p', text: form.opinion.trim() || opinion(list, items) });
    b.push({ type: 'counts', items: SEVS.map((s) => ({ sev: s, label: OB.t(SEV_NAME[s]), n: items.filter((e) => e.severity === s).length })) });
    if (items.length) {
      b.push({ type: 'table', head: [OB.t('No.'), OB.t('Severity'), OB.t('Vulnerability'), OB.t('Place'), OB.t('Confirmation')], widths: [9, 12, 34, 30, 15], rows: items.map((e) => [{ text: e.no, to: e.id }, { text: OB.t(SEV_NAME[e.severity]), sev: e.severity }, { text: e.title, to: e.id },
        { text: place(e.list[0]) + (e.list.length > 1 ? `\n${T('and {n} more', { n: e.list.length - 1 })}` : ''), mono: true }, OB.t({ request: 'By request', code: 'Code only', fixed: 'Fixed', 'false-positive': 'False positive' }[e.list[0].state])]) });
    }

    b.push({ type: 'h', level: 1, text: '2. ' + OB.t('Scope') });
    b.push({ type: 'table', head: [OB.t('Target'), OB.t('Endpoints'), OB.t('Places with findings')], widths: [56, 20, 24], rows: Array.from(at).map((s) => [{ text: siteName(s), mono: true }, OB.fmt(eps.filter((e) => e.site === s).length), OB.fmt(list.filter((f) => f.site === s).length)]) });
    b.push({ type: 'p', text: OB.t('The endpoints were collected from the traffic of the application while it was used. Functions that were not used during the assessment are not part of it.') });

    b.push({ type: 'h', level: 1, text: '3. ' + OB.t('Vulnerabilities') });
    if (items.length) items.forEach((e) => detail(b, e)); else b.push({ type: 'p', text: OB.t('No vulnerability to report.') });

    b.push({ type: 'h', level: 1, text: '4. ' + OB.t('Checks carried out') });
    coverage(b);

    b.push({ type: 'h', level: 1, text: OB.t('Appendix') });
    b.push({ type: 'h', level: 2, text: OB.t('Severity levels') }, { type: 'table', head: [OB.t('Severity'), OB.t('Meaning')], widths: [16, 84], rows: SEVS.map((s) => [{ text: OB.t(SEV_NAME[s]), sev: s }, OB.t(SEV_MEANING[s])]) });
    b.push({ type: 'h', level: 2, text: OB.t('Notes') }, { type: 'p', text: OB.t('Credentials in requests, responses and code are replaced by placeholders such as <secret-1>. The same placeholder always stands for the same value.') });
    if (opts.endpoints && eps.length) {
      b.push({ type: 'h', level: 2, text: OB.t('Tested endpoints') }, { type: 'table', head: [OB.t('Method'), OB.t('Host'), OB.t('Path')], widths: [12, 32, 56], rows: eps.slice(0, 1000).map((e) => [e.method, { text: e.site, mono: true }, { text: e.path, mono: true }]) });
      if (eps.length > 1000) b.push({ type: 'p', muted: true, text: T('and {n} more', { n: OB.fmt(eps.length - 1000) }) });
    }
    return { title: `${title} - ${target}`, lang: OB.lang, blocks: b };
  }

  async function render(format) {
    const r = await fetch('/api/report/' + format, { method: 'POST', headers: { 'X-OmniBurp-Token': OB.token(), 'Content-Type': 'application/json' }, body: JSON.stringify(build()) });
    if (r.status === 413) throw new Error(OB.t('The report is too large. Leave out requests and responses, or raise the lowest severity.'));
    if (!r.ok) throw new Error((await r.json()).error);
    return r;
  }

  // ------------------------------------------------------------------ view

  const frame = () => OB.$(root, '#rp-frame');

  async function preview() {
    const mine = ++seq, f = frame();
    try {
      const html = await (await render('html')).text();
      if (!root || mine !== seq) return;
      const y = f.contentWindow ? f.contentWindow.scrollY : 0;
      f.onload = () => { if (f.contentWindow) f.contentWindow.scrollTo(0, y); };
      f.srcdoc = html;
      OB.$$(root, '[data-get]').forEach((b) => { b.disabled = false; });
    } catch (e) { OB.fail(e); }
  }

  function changed() {
    unsaved = true;
    lists();
    clearTimeout(timer);
    timer = setTimeout(() => { save(); preview(); }, 300);
  }

  function lists() {
    const at = sites(), l = results(), [a, z] = period();
    OB.$(root, '#rp-from').value = form.from || a;
    OB.$(root, '#rp-to').value = form.to || z;
    OB.$(root, '#rp-target').placeholder = targets();
    OB.$(root, '#rp-opinion').placeholder = opinion(l.filter((f) => f.on), entries(l.filter((f) => f.on)));
    const box = OB.$(root, '#rp-sites');
    box.innerHTML = data.sites.length ? data.sites.map((s) => `<label class="d-flex gap-2 align-items-center py-1"><input class="form-check-input m-0" type="checkbox" data-site="${OB.esc(s.name)}" ${at.has(s.name) ? 'checked' : ''}>
        <span class="mono ellipsis">${OB.esc(siteName(s.name))}</span>${s.current ? '' : `<span class="small text-body-secondary text-nowrap ms-auto">${OB.t('saved audit')}</span>`}</label>`).join('') : OB.empty(OB.t('Nothing captured yet. Make sure Burp\'s proxy is intercepting the browser traffic.'));
    const vis = l.filter((f) => f.shown), left = l.length - vis.length;
    OB.$(root, '#rp-n').textContent = OB.t('{a} of {b} in the report').replace('{a}', vis.filter((f) => f.on).length).replace('{b}', l.length);
    const tbl = OB.$(root, '#rp-list'), y = tbl.scrollTop;
    tbl.innerHTML = (vis.length ? `<table class="table table-sm table-hover table-clickable" style="table-layout:fixed"><thead><tr><th style="width:34px"></th><th style="width:104px">${OB.t('Severity')}</th><th>${OB.t('Finding')}</th></tr></thead><tbody>${vis.map((f) => `
        <tr data-key="${OB.esc(f.key)}"><td><input class="form-check-input" type="checkbox" data-on ${f.ticked ? 'checked' : ''} aria-label="${OB.esc(OB.tx(f.title))}"></td>
        <td><select class="form-select form-select-sm py-0 ${form.sev[f.key] ? 'fw-bold' : ''}" data-sev aria-label="${OB.t('Severity')}">${SEVS.map((s) => `<option value="${s}" ${s === f.severity ? 'selected' : ''}>${OB.t(SEV_NAME[s])}</option>`).join('')}</select></td>
        <td class="ellip"><span title="${OB.esc(OB.tx(f.title))}">${OB.esc(OB.tx(f.title))}</span>${f.state === 'request' ? '' : ` <span class="badge text-bg-secondary">${OB.t({ code: 'Code only', fixed: 'Fixed', 'false-positive': 'False positive' }[f.state])}</span>`}
          <div class="mono small text-body-secondary ellipsis" title="${OB.esc(place(f))}">${OB.esc(place(f))}</div></td></tr>`).join('')}</tbody></table>` : OB.empty(OB.t('No result matches the settings.')))
      + (left ? `<div class="small text-body-secondary p-2">${OB.t('{n} result(s) are left out by the settings above.').replace('{n}', left)}</div>` : '');
    tbl.scrollTop = y;
  }

  async function load() {
    if (data) await save();
    const d = await OB.api('/api/report');
    if (!root) return;
    data = d;
    form = Object.assign({}, EMPTY, d.form);
    form.off = form.off || {};
    form.sev = form.sev || {};
    ['title', 'target', 'opinion'].forEach((k) => { OB.$(root, '#rp-' + k).value = form[k]; });
    OB.$(root, '#rp-running').hidden = !data.running;
    lists();
    preview();
  }

  async function get(kind) {
    const f = frame();
    if (kind === 'pdf') {
      // the browser names the file after the page
      const old = document.title;
      document.title = name();
      f.contentWindow.focus();
      f.contentWindow.print();
      document.title = old;
      return;
    }
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([await (await render(kind)).arrayBuffer()], { type: kind === 'docx' ? 'application/vnd.openxmlformats-officedocument.wordprocessingml.document' : 'text/html' }));
    a.download = `${name()}.${kind}`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 10000);
  }

  const name = () => `${build().title} ${day(Date.now())}`.replace(/[\\/:*?"<>|\s]+/g, '_').slice(0, 120);

  OB.register('report', {
    title: 'Security report',
    mount(el) {
      root = el;
      const check = (k, label) => `<div class="form-check"><input class="form-check-input" type="checkbox" id="rp-${k}" data-opt="${k}" ${opts[k] ? 'checked' : ''}><label class="form-check-label" for="rp-${k}">${OB.t(label)}</label></div>`;
      const input = (k, label, v, ph) => `<label class="form-label mt-2" for="rp-${k}">${OB.t(label)}</label><input class="form-control form-control-sm" id="rp-${k}" data-in="${k}" value="${OB.esc(v)}" placeholder="${OB.esc(ph || '')}">`;
      el.innerHTML = `
        <div class="ob-page-head"><div><h1>${OB.t('Security report')}</h1><div class="sub">${OB.t('Combines the results of the scanner, the AI and the code audits into one document.')}</div></div>
          <div class="d-flex gap-2 flex-wrap"><button class="btn btn-sm btn-outline-secondary" id="rp-reload">${OB.t('Refresh')}</button>
            <button class="btn btn-sm btn-outline-secondary" data-get="html" disabled>HTML</button><button class="btn btn-sm btn-outline-secondary" data-get="docx" disabled>Word</button>
            <button class="btn btn-sm btn-accent" data-get="pdf" disabled>${OB.t('Print / PDF')}</button></div></div>
        <div class="alert alert-info small py-2" id="rp-running" hidden>${OB.t('Tests are still running. Refresh when they are done to include all results.')}</div>
        <div class="row g-3">
          <div class="col-xl-5">
            <div class="card mb-3"><div class="card-header">${OB.t('Document')}</div><div class="card-body">
              ${input('title', 'Title', '', OB.t('Security assessment report'))}${input('target', 'Target', '')}${input('tester', 'Tested by', opts.tester, OB.t('Name or company'))}
              <div class="row g-2 mt-0"><div class="col-6"><label class="form-label" for="rp-from">${OB.t('From')}</label><input type="date" class="form-control form-control-sm" id="rp-from" data-in="from"></div>
                <div class="col-6"><label class="form-label" for="rp-to">${OB.t('To')}</label><input type="date" class="form-control form-control-sm" id="rp-to" data-in="to"></div></div>
              <label class="form-label mt-2" for="rp-opinion">${OB.t('Overall assessment')}</label><textarea class="form-control form-control-sm" rows="4" id="rp-opinion" data-in="opinion"></textarea>
              <div class="small text-body-secondary mt-1">${OB.t('Left empty, the text in grey is used.')}</div></div></div>
            <div class="card mb-3"><div class="card-header">${OB.t('Targets and content')}</div><div class="card-body">
              <div id="rp-sites" class="mb-2 scroll-y" style="max-height:180px"></div>
              <div class="d-flex align-items-center gap-2 mb-2"><label class="small" for="rp-min">${OB.t('Lowest severity')}</label><select class="form-select form-select-sm" style="width:auto" id="rp-min">${SEVS.map((s) => `<option value="${s}" ${s === opts.min ? 'selected' : ''}>${OB.t(SEV_NAME[s])}</option>`).join('')}</select></div>
              ${check('unproven', 'Vulnerabilities that were only read in the code')}${check('exchange', 'Requests and responses')}${check('code', 'Code with the detected line')}${check('endpoints', 'List of tested endpoints')}</div></div>
            <div class="card"><div class="card-header d-flex justify-content-between">${OB.t('Findings')}<span class="small text-body-secondary fw-normal" id="rp-n"></span></div>
              <div class="card-body p-0"><div id="rp-list" class="scroll-y" style="max-height:460px"></div>
              <div class="small text-body-secondary p-2 border-top">${OB.t('Untick false positives and adjust the severity to the real impact. Click a finding to check it.')}</div></div></div>
          </div>
          <div class="col-xl-7"><div class="card rp-preview"><div class="card-header">${OB.t('Preview')}</div><iframe id="rp-frame" sandbox="allow-same-origin allow-modals" title="${OB.t('Preview')}"></iframe></div>
            <div class="small text-body-secondary mt-2">${OB.t('Your entries here are kept in the project. Personal data in responses is not recognised, so check the report before you hand it over.')}</div></div>
        </div>`;
      el.addEventListener('input', (ev) => {
        const k = ev.target.dataset.in;
        if (!k || !data) return;
        (k === 'tester' ? opts : form)[k] = ev.target.value;
        changed();
      });
      el.addEventListener('change', (ev) => {
        if (!data) return;
        const t = ev.target, key = t.closest('[data-key]') && t.closest('[data-key]').dataset.key;
        if (t.dataset.opt) opts[t.dataset.opt] = t.checked;
        else if (t.id === 'rp-min') opts.min = t.value;
        else if (t.dataset.site !== undefined) { const s = sites(); if (t.checked) s.add(t.dataset.site); else s.delete(t.dataset.site); form.sites = Array.from(s); }
        else if (t.dataset.on !== undefined) form.off[key] = !t.checked;
        else if (t.dataset.sev !== undefined) form.sev[key] = t.value;
        else return;
        changed();
      });
      el.addEventListener('click', async (ev) => {
        const g = ev.target.closest('[data-get]'), row = ev.target.closest('[data-key]');
        try {
          if (g) await get(g.dataset.get);
          else if (ev.target.closest('#rp-reload')) await load();
          else if (row && !ev.target.closest('input, select')) {
            const f = data.findings.find((x) => x.key === row.dataset.key);
            if (f.source === 'code') OB.showIssue(f.ref); else OB.showFinding(await OB.api(f.ref), f.ref + '/report');
          }
        } catch (e) { OB.fail(e); }
      });
      load().catch(OB.fail);
    },
    unmount() { if (data) save(); data = null; root = null; },
  });
})();
