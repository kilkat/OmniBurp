/* AI orchestrator: Claude Code or Codex plans the test, picks tools and fuzz payloads, and reports what it proved. */
(function () {
  'use strict';
  const OB = window.OB;
  const SEVS = ['critical', 'high', 'medium', 'low', 'info'];
  const VENDOR = { claude: 'Anthropic', codex: 'OpenAI' };
  const PLAN_ICON = { done: '✓', in_progress: '●', pending: '○', skipped: '–' };
  let root = null, picker = null, poll = null, providers = [], settings = {}, inScope = 0;
  const form = { provider: 'claude', model: {}, custom: {}, effort: {}, program: '', scope: 'scope', mode: 'test' };
  let units = null, watch = null, codeFolder = false, history = null;
  // the part of the code an audit is limited to: all, api (code of endpoints) or code (single units)
  const cover = { by: 'all', picker: null, unitIds: new Set(), preview: null, asked: '', q: '' };
  const runUi = {};   // per run: { seq, collapsed, open: Set of expanded tool calls }

  // ------------------------------------------------------------------ model form

  const prov = () => providers.find((p) => p.id === form.provider) || { id: form.provider, models: [] };
  const model = () => prov().models.find((m) => m.id === form.model[form.provider]);

  function choice(value, label, current) {
    return `<option value="${OB.esc(value)}" ${value === current ? 'selected' : ''}>${OB.esc(label)}</option>`;
  }

  function renderModel() {
    const p = prov();
    if (!form.model[p.id] && !form.custom[p.id] && p.models.length) form.model[p.id] = p.models[0].id;
    const m = model(), cur = form.model[p.id] || '';
    const special = p.models.filter((x) => x.restricted), open = p.models.filter((x) => !x.restricted);
    const opts = (l) => l.map((x) => choice(x.id, x.label + (x.label === x.id ? '' : ' · ' + x.id) + (x.note && !x.restricted ? ` (${x.note} ${OB.t('optional')})` : ''), cur)).join('');
    const programs = m && m.programs.length ? m.programs : ['standard', 'daybreak_blue', 'daybreak_red'];
    if (m && m.programs.length && form.program && form.program !== 'standard' && !m.programs.includes(form.program)) form.program = '';
    const status = !p.installed ? `<span class="badge text-bg-danger">${OB.t('not installed')}</span> <a href="#/settings">${OB.t('Settings')}</a>`
      : p.signedIn === false ? `<span class="badge text-bg-warning">${OB.t('not signed in')}</span> ${OB.t('Run once in a terminal:')} <code>${OB.esc(p.signIn)}</code>`
        : `<span class="badge text-bg-success">${p.signedIn ? OB.t('ready') : OB.t('installed')}</span>`;
    OB.$(root, '#ai-model').innerHTML = `
      <div class="btn-group w-100 mb-2" role="group">${providers.map((x) => `<button type="button" class="btn btn-sm ${x.id === p.id ? 'btn-accent' : 'btn-outline-secondary'}" data-prov="${x.id}" aria-pressed="${x.id === p.id}">${OB.esc(x.name)}</button>`).join('')}</div>
      <div class="small mb-2 d-flex gap-2 align-items-center flex-wrap">${status}
        <span class="text-body-secondary mono ellipsis" title="${OB.esc(p.path || '')}">${OB.esc(p.version || '')}</span>
        <a href="#" class="ms-auto" data-refresh="1">${OB.t('check again')}</a></div>
      ${p.signedIn && p.billing ? `<div class="small mb-2 ${p.billing === 'api' ? 'text-warning-emphasis' : 'text-body-secondary'}">${p.billing === 'api' ? OB.t('Uses an API key: every run is billed by usage.')
        : OB.t('Signed in with a subscription ({p}): runs use up its allowance and are not billed as API usage.').replace('{p}', OB.esc(p.id === 'claude' ? 'Claude ' + p.plan.replace(/^./, (c) => c.toUpperCase()) : p.plan))}</div>` : ''}
      <div class="row g-2">
        <div class="col-sm-8"><label class="form-label" for="ai-m">${OB.t('Model')}</label>
          <select class="form-select form-select-sm" id="ai-m">
            ${open.length ? `<optgroup label="${OB.t('Any account')}">${opts(open)}</optgroup>` : ''}
            ${special.length ? `<optgroup label="${p.id === 'claude' ? OB.t('Only with CVP (Cyber Verification Program)') : OB.t('Only with Daybreak access')}">${opts(special)}</optgroup>` : ''}
            <option value="" ${m ? '' : 'selected'}>${OB.t('Enter a model id…')}</option></select></div>
        <div class="col-sm-4"><label class="form-label" for="ai-e">${OB.t('Effort')}</label>
          <select class="form-select form-select-sm" id="ai-e">${choice('', OB.t('default'), form.effort[p.id])}${(m ? m.efforts : ['low', 'medium', 'high', 'xhigh']).map((e) => choice(e, e, form.effort[p.id])).join('')}</select></div>
        ${m ? '' : `<div class="col-12"><input class="form-control form-control-sm mono" id="ai-custom" aria-label="${OB.t('Model')}" placeholder="${p.id === 'claude' ? 'claude-…' : 'gpt-…'}" value="${OB.esc(cur)}"></div>`}
        ${p.id === 'codex' ? `<div class="col-12"><label class="form-label" for="ai-p">${OB.t('Cyber access program')}</label>
          <select class="form-select form-select-sm" id="ai-p">${choice('', OB.t('account default'), form.program)}${programs.map((x) => choice(x, x, form.program)).join('')}</select></div>` : ''}
      </div>
      <div class="small text-body-secondary mt-2">${p.id === 'claude'
        ? OB.t('CVP is not required to choose a model, but without it Anthropic may decline security work. A verified organization gets fewer refusals and the Mythos models.')
        : OB.t('Daybreak is not required to choose a model, but without it OpenAI may decline code audits, payloads and tests. Choose a daybreak program only if OpenAI has approved you.')}
        ${OB.t('If the account cannot use the choice, the run continues with a general model and says so.')}</div>`;
    OB.$(root, '#ai-notice').textContent = OB.t('Requests and responses of the targets are sent to {v} while the run is active.').replace('{v}', VENDOR[p.id]);
    updateRun();
  }

  function initForm() {
    form.provider = settings.aiProvider;
    form.model = { claude: settings.aiClaudeModel, codex: settings.aiCodexModel };
    form.effort = { claude: settings.aiClaudeEffort, codex: settings.aiCodexEffort };
    form.program = settings.aiCodexProgram;
    OB.$(root, '#ai-req').value = settings.aiMaxRequests;
    OB.$(root, '#ai-min').value = settings.aiMaxMinutes;
    OB.$(root, '#ai-redact').checked = settings.aiRedact;
  }

  function updateRun() {
    if (!root) return;
    const audit = form.mode === 'audit', again = OB.$(root, '#ai-again').checked, p = prov();
    if (audit) renderScope();
    const seen = cover.by === 'all' ? units : cover.preview;
    const left = seen ? (again ? seen.total : seen.total - seen.audited) : 0;
    const n = audit ? Math.min(left, Math.max(1, Number(OB.$(root, '#ai-units').value) || 1)) : form.scope === 'scope' ? inScope : picker.selected().length;
    const b = OB.$(root, '#ai-run');
    b.textContent = '▶ ' + OB.t({ test: 'Start AI test on {t} endpoint(s)', audit: 'Audit {t} code unit(s)', advise: 'Recommend tests for {t} endpoint(s)' }[form.mode]).replace('{t}', n);
    OB.$$(root, '[data-mode]').forEach((x) => { x.classList.toggle('on', x.dataset.mode === form.mode); x.setAttribute('aria-pressed', x.dataset.mode === form.mode); });
    OB.$$(root, '[data-for]').forEach((x) => { x.hidden = !x.dataset.for.split(' ').includes(form.mode); });
    const sends = form.mode === 'test' || (audit && OB.$(root, '#ai-verify').checked);
    OB.$(root, '#ai-req').disabled = !sends;
    OB.$(root, '#ai-source-row').hidden = !codeFolder;
    if (units) OB.$(root, '#ai-units-n').innerHTML = OB.t('{a} of {b} code units audited').replace('{a}', OB.fmt(units.audited)).replace('{b}', OB.fmt(units.total)) + ` · <a href="#/code">${OB.t('Code audit')}</a>`;
    b.disabled = !n || !p.installed || p.signedIn === false || !form.model[p.id] || !OB.$(root, '#ai-auth').checked;
    OB.$(root, '#ai-picker').hidden = form.scope === 'scope';
    OB.$(root, '#ai-scope-n').textContent = OB.t('{n} endpoint(s) in scope').replace('{n}', inScope);
  }

  // ------------------------------------------------------------------ what an audit covers

  const WHY = { response: 'part of the response', loaded: 'loaded by the page', calls: 'calls the API', similar: 'calls a path with the same ending', unit: 'selected', file: 'selected' };
  const scopeBody = () => (cover.by === 'api' ? { endpointIds: cover.picker.selected() } : { unitIds: Array.from(cover.unitIds) });
  const base = (f) => OB.esc(f.replace(/^.*\/(?=[^/])/, ''));
  const short = (f) => OB.esc(f.replace(/^https?:\/\/[^/]+/, '').replace(/^[^→]*→\s*/, '') || f);

  const calledFirst = (l) => { const n = (e) => (cover.called && cover.called.has(e.id) ? 0 : 1); return l.slice().sort((a, b) => n(a) - n(b)); };

  /** Marks the APIs that the captured code calls. */
  async function markCalled() {
    if (!units || cover.marked === units.seen) return;
    cover.marked = units.seen;
    try {
      const c = await OB.api('/api/code');
      if (!root) return;
      cover.called = new Set(c.routes.map((r) => r.endpointId).filter(Boolean));
      cover.picker.setItems(calledFirst(cover.picker.items()));
    } catch (e) { /* the badges are only a help */ }
  }

  /** Asks the server which code the selection covers, once per selection and state of the code. */
  async function previewScope() {
    const body = { scope: scopeBody(), allowSource: codeFolder && OB.$(root, '#ai-source').checked };
    const key = JSON.stringify(body) + (units ? units.seen : '');
    if (cover.asked === key) return;
    cover.asked = key;
    if (!Object.values(body.scope)[0].length) { cover.preview = null; return; }
    try {
      const p = await OB.post('/api/code/scope', body);
      if (!root || cover.asked !== key) return;
      cover.preview = p;
      // whoever comes from a button of that code or API wants it audited, also when there is a result
      if (cover.direct && p.total && p.audited === p.total) OB.$(root, '#ai-again').checked = true;
      cover.direct = false;
      updateRun();
    } catch (e) { if (root && cover.asked === key) { cover.preview = null; OB.fail(e); } }
  }

  function renderScope() {
    OB.$(root, '#ai-api').hidden = cover.by !== 'api';
    OB.$(root, '#ai-code').hidden = cover.by !== 'code';
    const box = OB.$(root, '#ai-covers');
    box.hidden = cover.by === 'all';
    if (cover.by === 'all') return;
    previewScope();
    if (cover.by === 'api') markCalled();
    const p = cover.preview, again = OB.$(root, '#ai-again').checked;
    if (!p) { box.innerHTML = `<div class="small text-body-secondary">${OB.t(cover.by === 'api' ? 'Choose the APIs whose code is to be audited: the code that calls them and, for pages and scripts, the code they consist of.' : 'Choose the code that is to be audited.')}</div>`; return; }
    const note = (t, n) => `<div class="small text-warning-emphasis mt-1">${OB.t(t).replace('{n}', OB.fmt(n))}</div>`;
    box.innerHTML = `<div class="small fw-semibold">${OB.t('{n} code unit(s) in {f} file(s)').replace('{n}', OB.fmt(p.total)).replace('{f}', OB.fmt(p.files))}${p.audited ? ` · ${OB.t('{n} audited already').replace('{n}', OB.fmt(p.audited))}` : ''}</div>
      ${cover.by === 'api' && p.units.length ? `<div class="scope-list">${p.units.map((u) => `<button type="button" data-open="${OB.esc(u.fileId)}" data-unit="${OB.esc(u.id)}" title="${OB.esc(u.file)}:${u.line}"><span class="ellipsis mono">${OB.esc(u.name)} <span class="text-body-secondary">${base(u.file)}:${u.line}</span></span><span class="text-body-secondary text-nowrap">${OB.t(WHY[u.why] || u.why)}${u.audited ? ' ✓' : ''}</span></button>`).join('')}</div>` : ''}
      ${p.total && p.audited === p.total && !again ? note('Everything selected has a result already. Turn on "audit again" to repeat it.', 0) : ''}
      ${p.without.length ? note('No captured code belongs to {n} of the selected APIs.', p.without.length) : ''}
      ${Object.keys(p.skipped).length ? `<div class="small text-body-secondary mt-1">${OB.t('Left out:')} ${Object.entries(p.skipped).map(([k, n]) => `${OB.esc(OB.t('skip.' + k))} ${OB.fmt(n)}`).join(', ')}</div>` : ''}
      ${p.folder ? note('{n} selected unit(s) belong to the source folder; turn on "include the source folder".', p.folder) : ''}
      ${p.outOfScope ? note('{n} selected unit(s) lie outside the target scope and are left out.', p.outOfScope) : ''}`;
  }

  /** Units by file, with a box for the whole file. */
  function renderCode() {
    const box = OB.$(root, '#ai-code-list'), all = (units && units.list) || [], q = cover.q;
    const files = new Map();
    all.forEach((u) => { if (!q || (u.file + ' ' + u.name).toLowerCase().includes(q)) { if (!files.has(u.fileId)) files.set(u.fileId, []); files.get(u.fileId).push(u); } });
    const top = box.scrollTop, tick = (on) => (on ? 'checked' : '');
    let shown = 0;
    box.innerHTML = files.size ? Array.from(files.values()).map((l) => {
      if (shown > 600) return '';
      shown += l.length;
      const n = l.filter((u) => cover.unitIds.has(u.id)).length;
      return `<label class="picker-row file"><input class="form-check-input" type="checkbox" data-whole="${OB.esc(l[0].fileId)}" ${tick(n === l.length)}><span class="path"><span class="ellipsis mono" title="${OB.esc(l[0].file)}">${short(l[0].file)}</span></span><span class="small text-body-secondary">${n ? n + '/' : ''}${l.length}</span></label>
        ${l.map((u) => `<label class="picker-row unit"><input class="form-check-input" type="checkbox" data-one="${OB.esc(u.id)}" ${tick(cover.unitIds.has(u.id))}><span class="path"><span class="ellipsis mono" title="${OB.esc(u.name)}">${OB.esc(u.name)}</span></span><span class="small text-body-secondary text-nowrap">${u.verdict ? '✓ ' : ''}${OB.t('line {n}').replace('{n}', u.line)}</span></label>`).join('')}`;
    }).join('') + (shown > 600 ? `<div class="small text-body-secondary p-2">${OB.t('Narrow the search to see more code.')}</div>` : '') : OB.empty(OB.t(all.length ? 'Nothing matches the filter.' : 'No code has been captured yet.'));
    box.scrollTop = top;
    OB.$(root, '#ai-code-n').textContent = OB.t('{n} selected').replace('{n}', OB.fmt(cover.unitIds.size));
  }

  function chooseCode(ev) {
    const w = ev.target.closest('[data-whole]'), o = ev.target.closest('[data-one]');
    const ids = w ? units.list.filter((u) => u.fileId === w.dataset.whole && (!cover.q || (u.file + ' ' + u.name).toLowerCase().includes(cover.q))).map((u) => u.id) : o ? [o.dataset.one] : [];
    ids.forEach((id) => { if (ev.target.checked) cover.unitIds.add(id); else cover.unitIds.delete(id); });
    renderCode();
    updateRun();
  }

  /** Settings that runs and the watcher share. */
  function common() {
    return {
      provider: form.provider, model: form.model[form.provider], effort: form.effort[form.provider] || '', program: form.program,
      goal: OB.$(root, '#ai-goal').value, lang: OB.lang, authorized: OB.$(root, '#ai-auth').checked, redact: OB.$(root, '#ai-redact').checked,
      autoResume: OB.$(root, '#ai-resume').checked,
    };
  }

  function renderWatch() {
    const w = watch || {};
    OB.$(root, '#ai-watch').innerHTML = `
      <div class="small text-body-secondary mb-2">${OB.t('While you browse, new code is audited and new endpoints get test recommendations. It sends nothing to the target, but code and traffic go to {v} and use your quota. It stops when Burp closes.').replace('{v}', VENDOR[form.provider])}</div>
      ${w.on ? `<div class="d-flex gap-2 align-items-center flex-wrap"><span class="badge text-bg-success">${OB.t('on')}</span><span class="small">${OB.esc(w.model)} · ${[w.audit && OB.t('Code audit'), w.advise && OB.t('Recommended tests')].filter(Boolean).join(', ')} · ${OB.t('{a} of {b} runs this hour').replace('{a}', w.runsLastHour).replace('{b}', w.perHour)}</span>
          <button class="btn btn-sm btn-outline-danger ms-auto" data-watch="0">${OB.t('Turn off')}</button></div>`
        : `<div class="d-flex gap-3 align-items-center flex-wrap"><div class="form-check m-0"><input class="form-check-input" type="checkbox" id="aw-audit" checked><label class="form-check-label" for="aw-audit">${OB.t('Audit new code')}</label></div>
          <div class="form-check m-0"><input class="form-check-input" type="checkbox" id="aw-advise" checked><label class="form-check-label" for="aw-advise">${OB.t('Recommend tests for new endpoints')}</label></div>
          <div class="d-flex align-items-center gap-1"><label class="small" for="aw-hour">${OB.t('Runs per hour')}</label><input type="number" min="1" max="60" value="12" class="form-control form-control-sm" style="width:70px" id="aw-hour"></div>
          <button class="btn btn-sm btn-outline-secondary ms-auto" data-watch="1">${OB.t('Turn on')}</button></div>`}
      ${w.on && w.waitsUntil ? `<div class="alert alert-secondary small py-2 mt-2 mb-0">${OB.t('Waiting for the usage limit of the AI account; goes on at {t}.').replace('{t}', when(w.waitsUntil))}</div>` : ''}
      ${w.error ? `<div class="alert alert-warning small py-2 mt-2 mb-0">${OB.esc(w.error)}</div>` : ''}`;
  }

  async function toggleWatch(on) {
    try {
      watch = await OB.post('/api/ai/watcher', on ? { ...common(), on: true, audit: OB.$(root, '#aw-audit').checked, advise: OB.$(root, '#aw-advise').checked, perHour: Number(OB.$(root, '#aw-hour').value) } : { on: false });
      renderWatch();
    } catch (e) { OB.fail(e); }
  }

  async function run() {
    const body = { ...common(), mode: form.mode, verify: OB.$(root, '#ai-verify').checked, again: OB.$(root, '#ai-again').checked, allowSource: codeFolder && OB.$(root, '#ai-source').checked,
      maxUnits: Number(OB.$(root, '#ai-units').value),
      maxRequests: Number(OB.$(root, '#ai-req').value), maxMinutes: Number(OB.$(root, '#ai-min').value),
      allowDestructive: OB.$(root, '#ai-destr').checked, allowExternal: OB.$(root, '#ai-ext').checked,
    };
    if (form.scope !== 'scope' && form.mode !== 'audit') body.endpointIds = picker.selected();
    if (form.mode === 'audit' && cover.by !== 'all') body.scope = scopeBody();
    try {
      await OB.post('/api/ai/runs', body);
      OB.toast(OB.t({ test: 'AI test started', audit: 'Code audit started', advise: 'Recommendation started' }[form.mode]), 'info');
      refresh();
    } catch (e) { OB.fail(e); }
  }

  // ------------------------------------------------------------------ runs

  /** Headings, lists, tables, bold and code are all the formatting a summary needs. Escaped first, so nothing else gets through. */
  function markdown(s) {
    const inline = (t) => t.replace(/`([^`]+)`/g, '<code>$1</code>').replace(/\*\*([^*]+)\*\*/g, '<b>$1</b>');
    let out = '', list = false, code = null, table = null;
    const endTable = () => { if (table !== null) { out += `<table class="table table-sm mb-2">${table}</table>`; table = null; } };
    OB.esc(s).split('\n').forEach((l) => {
      if (/^\s*```/.test(l)) {
        if (code === null) { code = []; } else { out += `<pre class="raw">${code.join('\n')}</pre>`; code = null; }
        return;
      }
      if (code !== null) { code.push(l); return; }
      if (/^\s*\|.*\|\s*$/.test(l)) {
        const cells = l.trim().slice(1, -1).split('|').map((c) => c.trim());
        if (cells.every((c) => /^:?-+:?$/.test(c))) return;
        const tag = table === null ? 'th' : 'td';
        table = (table || '') + `<tr>${cells.map((c) => `<${tag}>${inline(c)}</${tag}>`).join('')}</tr>`;
        return;
      }
      endTable();
      const li = l.match(/^\s*(?:[-*]|\d+\.)\s+(.*)/), h = l.match(/^#{1,6}\s+(.*)/);
      if (list && !li) { out += '</ul>'; list = false; }
      if (li) { out += (list ? '' : '<ul>') + `<li>${inline(li[1])}</li>`; list = true; }
      else if (h) out += `<h3>${inline(h[1])}</h3>`;
      else if (l.trim()) out += `<p>${inline(l)}</p>`;
    });
    endTable();
    if (code !== null) out += `<pre class="raw">${code.join('\n')}</pre>`;
    return out + (list ? '</ul>' : '');
  }

  function brief(args) {
    if (!args) return '';
    const ep = args.endpoint_id && picker && picker.items().find((e) => e.id === args.endpoint_id);
    const parts = [];
    if (ep) parts.push(`${ep.method} ${ep.path}${ep.operation ? ' · ' + ep.operation : ''}`);
    if (args.checks) parts.push([].concat(args.checks).join(', '));
    if (args.points) parts.push([].concat(args.points).join(', '));
    if (args.sets) parts.push('[' + [].concat(args.sets).join(', ') + ']');
    if (args.payloads) parts.push(Object.keys(args.payloads).map((k) => `${k} × ${[].concat(args.payloads[k]).length}`).join(', '));
    if (args.set) parts.push(Object.entries(args.set).map(([k, v]) => `${k}=${v}`).join(' '));
    if (args.method || args.target) parts.push([args.method, args.target].filter(Boolean).join(' '));
    if (args.session) parts.push('session=' + args.session);
    ['title', 'job_id', 'query', 'kind', 'value', 'path', 'file_id', 'verdict', 'unit_id', 'issue_id', 'status'].forEach((k) => { if (args[k]) parts.push(String(args[k])); });
    return parts.join(' · ');
  }

  function eventHtml(e, ui) {
    if (e.type === 'text') return `<div class="ai-text">${markdown(e.text)}</div>`;
    if (e.type !== 'tool') return `<div class="ai-note">${OB.esc(e.text)}</div>`;
    const open = ui.open.has(e.n);
    return `<button type="button" class="ai-tool ${e.status}" data-ev="${e.n}" aria-expanded="${open}"><span class="dot"></span><b>${OB.esc(e.tool)}</b>
      <span class="ellipsis mono">${OB.esc(brief(e.args))}</span><span class="res">${OB.esc(e.status === 'running' ? OB.t('running') : e.text || '')}</span></button>
      ${open ? OB.raw(JSON.stringify(e.args, null, 2) + (e.status === 'failed' ? '\n\n' + e.text : '')) + (e.job ? `<a href="#" class="small" data-job-link="${OB.esc(e.job)}">${OB.t('Open job')} ${OB.esc(e.job)}</a>` : '') : ''}`;
  }

  function card(r) {
    const ui = runUi[r.id];
    const el = OB.el(`<div class="card job-card ${ui.collapsed ? 'collapsed' : ''}" data-run="${r.id}">
      <div class="card-header d-flex align-items-center gap-2 flex-wrap"><span class="job-caret">▾</span><span data-p="head" class="d-contents"></span></div>
      <div class="card-body p-2"><div data-p="note"></div><div data-p="plan"></div><div data-p="units"></div><div data-p="findings"></div><div data-p="advice"></div><div data-p="summary"></div>
        <div class="form-label mt-2">${OB.t('Timeline')}</div><div class="ai-timeline" data-p="events"></div></div></div>`);
    el.querySelector('.card-header').addEventListener('click', (ev) => {
      if (ev.target.closest('button')) return;
      ui.collapsed = !ui.collapsed;
      el.classList.toggle('collapsed', ui.collapsed);
    });
    el.addEventListener('click', async (ev) => {
      const t = ev.target;
      if (await OB.suggestionClick(ev, (id) => (ui.advice || []).find((s) => s.id === id))) return;
      const row = t.closest('tr[data-f]'), issue = t.closest('tr[data-issue]'), tool = t.closest('[data-ev]'), job = t.closest('[data-job-link]');
      if (row) {
        try { OB.showFinding(await OB.api(`/api/ai/runs/${r.id}/findings/${row.dataset.f}`), `/api/ai/runs/${r.id}/findings/${row.dataset.f}/report`); } catch (e) { OB.fail(e); }
      } else if (issue) {
        OB.showIssue(issue.dataset.issue);
      } else if (tool) {
        const n = Number(tool.dataset.ev);
        if (ui.open.has(n)) ui.open.delete(n); else ui.open.add(n);
        const e = ui.events.get(n);
        tool.parentElement.innerHTML = eventHtml(e, ui);
      } else if (job) {
        ev.preventDefault();
        OB.go(job.dataset.jobLink.startsWith('scan') ? 'scanner' : 'fuzzer', { result: job.dataset.jobLink });
      } else if (t.closest('[data-delete]')) {
        if (await OB.deleteResult('/api/ai/runs/' + r.id)) refresh();
      } else if (t.closest('[data-cancel]')) {
        try { await OB.post(`/api/ai/runs/${r.id}/cancel`); refresh(); } catch (e) { OB.fail(e); }
      } else if (t.closest('[data-resume]')) {
        const b = t.closest('[data-resume]'), other = b.dataset.resume === 'model';
        b.disabled = true;
        try {
          await OB.post(`/api/ai/runs/${r.id}/resume`, other ? { provider: form.provider, model: form.model[form.provider], effort: form.effort[form.provider] || '', program: form.program } : {});
          OB.toast(OB.t('Continuing'), 'info');
          refresh();
        } catch (e) { b.disabled = false; OB.fail(e); }
      }
    });
    return el;
  }

  /** Updates one part of a card only when it changed, so selections and scroll positions survive polling. */
  function part(el, name, html) {
    const p = el.querySelector(`[data-p="${name}"]`);
    if (p._html !== html) { p._html = html; p.innerHTML = html; }
  }

  /** A point in time as short as it can be said. */
  const when = (ts) => new Date(ts).toLocaleString([], { ...(new Date(ts).toDateString() === new Date().toDateString() ? {} : { month: 'short', day: 'numeric' }), hour: '2-digit', minute: '2-digit' });

  /** Working time; pauses do not count. */
  function worked(r) {
    if (!r.activeMs && !r.resumedAt) return OB.dur(r.startedAt, r.finishedAt);
    const s = Math.round((r.activeMs + (r.status === 'running' && r.resumedAt ? Date.now() - r.resumedAt : 0)) / 1000);
    return s < 90 ? s + 's' : Math.floor(s / 60) + 'm ' + (s % 60) + 's';
  }

  /** Why a run is not finished and how it goes on. */
  function resumeHtml(r) {
    const paused = r.status === 'paused', other = `${prov().name || form.provider} · ${form.model[form.provider] || ''}`;
    if (!paused && !r.resumable) return '';
    const why = { usage: 'The usage limit of the AI account was reached. Everything found so far is saved.', credits: 'The AI account has no credit left. Everything found so far is saved.', busy: 'The AI provider is overloaded at the moment. Everything found so far is saved.' }[r.pausedBy];
    const next = !paused ? '' : r.resumeAt ? OB.t('It goes on by itself at {t}.').replace('{t}', `<b>${when(r.resumeAt)}</b>`) + ` <span class="text-body-secondary">${OB.t('Burp has to stay open until then.')}</span>`
      : r.resetsAt > Date.now() ? OB.t('The limit is lifted at {t}. Press Continue after that.').replace('{t}', `<b>${when(r.resetsAt)}</b>`) : OB.t('Press Continue when the account can be used again, or continue with another model.');
    const same = form.provider === r.provider && form.model[form.provider] === r.model;
    return `<div class="alert ${paused ? 'alert-warning' : 'alert-secondary'} py-2 small mb-2">${paused ? `<div>${OB.t(why || 'The run is paused.')} ${next}</div>${r.pauseNote ? `<div class="mono text-body-secondary mt-1">${OB.esc(r.pauseNote)}</div>` : ''}` : `<div>${r.unitsLeft ? OB.t('{n} code unit(s) are still open. The run can go on where it stopped.').replace('{n}', OB.fmt(r.unitsLeft)) : OB.t('The run can go on where it stopped.')}</div>`}
      <div class="d-flex gap-2 mt-2 flex-wrap"><button class="btn btn-sm btn-accent" data-resume="same">${OB.t(paused && r.resumeAt ? 'Continue now' : 'Continue')}</button>
        ${same || !form.model[form.provider] ? '' : `<button class="btn btn-sm btn-outline-secondary" data-resume="model">${OB.t('Continue with {m}').replace('{m}', OB.esc(other))}</button>`}
        ${paused && r.resumeAt ? `<button class="btn btn-sm btn-outline-secondary" data-cancel="1">${OB.t('Do not continue automatically')}</button>` : ''}</div></div>`;
  }

  function render(el, r) {
    const active = r.status === 'running' || r.status === 'queued';
    const sev = {};
    r.findings.forEach((f) => { sev[f.severity] = (sev[f.severity] || 0) + 1; });
    const u = r.usage;
    runUi[r.id].advice = r.suggestions;
    part(el, 'head', `<span class="badge text-bg-secondary">${OB.t({ test: 'Test', audit: 'Code audit', advise: 'Recommendations' }[r.mode])}</span>${r.auto ? `<span class="badge op-badge">${OB.t('automatic')}</span>` : ''}<span class="fw-semibold">${OB.esc(r.providerName)} · ${OB.esc(r.model)}</span>${r.program ? `<span class="badge op-badge">${OB.esc(r.program)}</span>` : ''}${r.requestedModel ? `<span class="badge text-bg-warning" title="${OB.esc(r.requestedModel + (r.requestedProgram ? ' · ' + r.requestedProgram : ''))}">${OB.t('substitute model')}</span>` : ''}
      ${OB.jobBadge(r.status)} ${SEVS.filter((s) => sev[s]).map((s) => `<span class="sev-pill sev-${s}" title="${s}">${sev[s]}</span>`).join(' ')}
      <span class="ms-auto d-flex align-items-center gap-2"><span class="small text-body-secondary">${r.mode === 'advise' || (r.mode === 'audit' && !r.verify) ? '' : `${OB.fmt(r.requests)}/${OB.fmt((r.requestsBefore || 0) + r.maxRequests)} ${OB.t('req')} · `}${worked(r)}${u ? ` · ${OB.fmt(u.inputTokens + u.outputTokens)} ${OB.t('tokens')}${u.costUsd ? ` · <span title="${OB.t('What the same usage would cost through the API. With a subscription it is not billed.')}">${OB.t('{c} at API rates').replace('{c}', '$' + u.costUsd.toFixed(2))}</span>` : ''}` : ''}</span>
      ${active ? `<button class="btn btn-sm btn-outline-danger" data-cancel="1">${OB.t('Stop')}</button>` : OB.deleteButton(r.id)}</span>`);
    part(el, 'note', (r.error ? `<div class="alert alert-danger py-2 small mb-2">${OB.esc(r.error)}</div>` : '')
      + (r.limitReached ? `<div class="alert alert-warning py-1 px-2 small mb-2">${r.limitReached === 'time' ? OB.t('Stopped at the time limit; findings so far are kept.') : OB.t('The request budget was used up.')}</div>` : '')
      + resumeHtml(r)
      + (r.scope ? `<div class="small mb-2"><span class="text-body-secondary">${OB.t(r.scope.kind === 'api' ? 'Only the code of' : 'Only')}</span> ${r.scope.names.slice(0, 4).map((n) => `<span class="chip m-0 mono">${OB.esc(n)}</span>`).join(' ')}${r.scope.count > 4 ? ` <span class="text-body-secondary" title="${OB.esc(r.scope.names.slice(4).join('\n'))}">${OB.t('and {n} more').replace('{n}', OB.fmt(r.scope.count - 4))}</span>` : ''}</div>` : '')
      + (r.goal ? `<div class="small text-body-secondary mb-2">${OB.esc(r.goal)}</div>` : ''));
    part(el, 'plan', r.plan.length ? `<div class="form-label">${OB.t('Plan')}</div><ul class="ai-plan">${r.plan.map((s) => `<li class="${OB.esc(s.status)}"><span>${PLAN_ICON[s.status] || '○'}</span>${OB.esc(s.title)}</li>`).join('')}</ul>` : '');
    part(el, 'units', r.mode !== 'audit' ? '' : `<div class="d-flex justify-content-between small"><span>${OB.t('{a} of {b} code units audited').replace('{a}', OB.fmt(r.unitsDone)).replace('{b}', OB.fmt(r.unitsTotal))}</span>
        <a href="#/code">${OB.t('{n} saved vulnerability(ies)').replace('{n}', OB.fmt(r.issueIds.length))}</a></div>
      <div class="progress my-1" style="height:6px"><div class="progress-bar" style="width:${r.unitsTotal ? 100 * r.unitsDone / r.unitsTotal : 0}%"></div></div>${issuesTable((units ? units.issues : []).filter((i) => r.issueIds.includes(i.id)))}`);
    part(el, 'advice', r.mode === 'advise' && r.status === 'done' && !r.suggestions.length ? `<div class="alert alert-warning py-2 small my-2">${OB.t('The model gave no recommendation. The summary below says why.')}</div>` : r.suggestions.length ? `<div class="form-label mt-2">${OB.t('Recommended tests')} (${r.suggestions.length})</div>${OB.suggestionsHtml(r.suggestions, (id) => {
      const e = picker && picker.items().find((x) => x.id === id);
      return e ? `${OB.esc(e.method)} ${OB.pathLabel(e)}` : '';
    })}` : '');
    part(el, 'findings', r.findings.length ? `<div class="d-flex mt-2 align-items-center"><div class="form-label m-0">${OB.t('Findings')}</div><a class="small ms-auto" href="${OB.withToken(`/api/ai/runs/${r.id}/report?download=1&lang=${OB.lang}`)}">${OB.t('Download report')}</a></div><table class="table table-sm table-hover table-clickable" style="table-layout:fixed"><thead><tr>
      <th style="width:78px">${OB.t('Severity')}</th><th>${OB.t('Finding')}</th><th style="width:36%">${OB.t('Endpoint')}</th></tr></thead><tbody>${r.findings.map((f) => `<tr data-f="${OB.esc(f.id)}"><td>${OB.sevBadge(f.severity)}</td>
        <td class="ellip" title="${OB.esc(f.title)}">${OB.esc(f.title)} <span class="conf">${OB.esc(f.confidence)}</span></td>
        <td class="ellip mono small" title="${OB.esc(f.url || '')}">${f.method ? OB.esc(f.method) + ' ' : ''}${OB.esc(f.url || '')}</td></tr>`).join('')}</tbody></table>` : '');
    part(el, 'summary', r.summary && !active ? `<div class="form-label mt-2">${OB.t('Summary')}</div><div class="ai-summary">${markdown(r.summary)}</div>` : '');
  }

  /** What a code audit saved, with the line; the code opens with the place marked. */
  const issuesTable = (l) => (l.length ? `<table class="table table-sm table-hover table-clickable" style="table-layout:fixed"><thead><tr><th style="width:78px">${OB.t('Severity')}</th><th>${OB.t('Vulnerability')}</th>
      <th style="width:36%">${OB.t('Detected line')}</th></tr></thead><tbody>${l.sort((a, b) => SEVS.indexOf(a.severity) - SEVS.indexOf(b.severity)).map((i) => `<tr data-issue="${OB.esc(i.id)}"><td>${OB.sevBadge(i.severity)}</td>
        <td class="ellip" title="${OB.esc(i.title)}">${OB.esc(i.title)}${i.status === 'verified' ? ` <span class="badge text-bg-danger">${OB.t('Verified')}</span>` : ''}</td>
        <td class="ellip mono small" title="${OB.esc(i.file)}:${i.line}">${OB.esc(i.file.replace(/^.*\/(?=[^/])/, ''))}:${i.line}</td></tr>`).join('')}</tbody></table>` : '');

  function events(el, ui, list) {
    const box = el.querySelector('[data-p="events"]');
    const follow = box.scrollTop + box.clientHeight >= box.scrollHeight - 30;
    list.forEach((e) => {
      ui.events.set(e.n, e);
      let row = box.querySelector(`[data-n="${e.n}"]`);
      if (!row) { row = document.createElement('div'); row.dataset.n = e.n; box.appendChild(row); }
      row.innerHTML = eventHtml(e, ui);
    });
    if (follow) box.scrollTop = box.scrollHeight;
  }

  // cards are added between requests, so two runs at a time would add them twice
  const refresh = OB.single(async () => {
    if (!root) return;
    const [list, w, v] = await Promise.all([history.load(), OB.api('/api/ai/watcher'), OB.api('/api/code/version')]);
    if (!root) return;
    if (!watch || w.on !== watch.on || w.error !== watch.error || w.runsLastHour !== watch.runsLastHour || w.waitsUntil !== watch.waitsUntil) { watch = w; renderWatch(); }
    if (!units || units.seen !== v.code + '|' + v.audits) {
      const a = await OB.api('/api/code/audit');
      if (!root) return;
      units = { total: a.total, audited: a.audited, issues: a.issues, list: a.units, seen: v.code + '|' + v.audits };
      codeFolder = !!v.folder;
      const known = new Set(a.units.map((u) => u.id));
      cover.unitIds.forEach((id) => { if (!known.has(id)) cover.unitIds.delete(id); });
      if (cover.files) { a.units.forEach((u) => { if (cover.files.includes(u.fileId)) cover.unitIds.add(u.id); }); cover.files = null; }
      renderCode();
      updateRun();
    }
    const box = OB.$(root, '#ai-runs');
    if (!list.length) { box.innerHTML = OB.empty(OB.t('Choose targets and a model, then start. The plan, every tool call and the proven findings appear here.')); return; }
    if (box.querySelector(':scope > .empty')) box.innerHTML = '';
    const ids = new Set(list.map((r) => r.id));
    OB.$$(box, '[data-run]').forEach((c) => { if (!ids.has(c.dataset.run)) c.remove(); });
    let prev = null;
    for (const r of list) {
      let el = box.querySelector(`[data-run="${r.id}"]`);
      const ui = runUi[r.id] = runUi[r.id] || { open: new Set(), collapsed: list.indexOf(r) > 0 };
      if (r.id === history.focus) { ui.collapsed = false; if (el) el.classList.remove('collapsed'); }
      if (!el) {
        ui.seq = 0;
        ui.events = new Map();
        el = card(r);
        if (prev) prev.after(el); else box.prepend(el);
      }
      render(el, r);
      if (r.seq > ui.seq) {
        const full = await OB.api(`/api/ai/runs/${r.id}?since=${ui.seq}`);
        if (!root) return;
        events(el, ui, full.events);
        ui.seq = full.seq;
      }
      prev = el;
    }
    history.done(box, refresh);
  });

  // ------------------------------------------------------------------ view

  async function loadEndpoints() {
    const eps = (await OB.api('/api/endpoints')).items;
    if (!root) return;
    inScope = eps.filter((e) => e.inScope === true).length;
    picker.setItems(eps);
    cover.picker.setItems(calledFirst(eps));
    updateRun();
  }

  async function loadProviders(refreshNow) {
    providers = await OB.api('/api/ai/providers' + (refreshNow ? '?refresh=1' : ''));
    if (root) renderModel();
  }

  OB.register('ai', {
    title: 'AI orchestrator',
    async mount(el, state) {
      root = el;
      form.scope = state.ids && state.ids.length ? 'pick' : form.scope;
      form.mode = state.mode || (state.ids && state.ids.length ? 'test' : form.mode);
      units = null; watch = null;
      const only = state.scope || {};
      if (state.mode === 'audit') cover.by = only.endpointIds ? 'api' : only.unitIds || only.fileIds ? 'code' : 'all';
      if (only.unitIds || only.fileIds) { cover.unitIds = new Set(only.unitIds || []); cover.files = only.fileIds || null; }
      cover.preview = null; cover.asked = ''; cover.q = ''; cover.marked = ''; cover.direct = !!state.scope;
      history = OB.history('/api/ai/runs', state.result, 'data-run');
      const modeTab = (k, title, sub) => `<button type="button" data-mode="${k}"><b>${OB.t(title)}</b><small>${OB.t(sub)}</small></button>`;
      const toggle = (id, label, on) => `<div class="form-check form-switch m-0"><input class="form-check-input" type="checkbox" id="${id}" ${on ? 'checked' : ''}><label class="form-check-label" for="${id}">${OB.t(label)}</label></div>`;
      el.innerHTML = `
        <div class="ob-page-head"><div><h1>${OB.t('AI orchestrator')}</h1><div class="sub">${OB.t('The model reads the collected traffic, plans the test, picks checks and fuzz payloads per endpoint, and reports only what it proved.')}</div></div></div>
        <div class="row g-3">
          <div class="col-xl-5">
            <div class="mode-tabs mb-3" role="group" aria-label="${OB.t('What should the AI do?')}">
              ${modeTab('test', 'Test', 'Plan, choose tools, fuzz and prove vulnerabilities')}
              ${modeTab('audit', 'Code audit', 'Read collected code unit by unit and save vulnerabilities')}
              ${modeTab('advise', 'Recommend', 'Tactics and payloads per endpoint, sends nothing')}</div>
            <div class="card mb-3" data-for="audit"><div class="card-header"><span class="step">1</span>${OB.t('Code')}</div><div class="card-body">
              <div class="small mb-2" id="ai-units-n"></div>
              ${[['all', 'All captured code'], ['api', 'Only the code of selected APIs'], ['code', 'Only selected code']].map(([k, t]) => `<div class="form-check"><input class="form-check-input" type="radio" name="ai-part" id="ai-part-${k}" value="${k}" ${cover.by === k ? 'checked' : ''}><label class="form-check-label" for="ai-part-${k}">${OB.t(t)}</label></div>`).join('')}
              <div class="my-2" id="ai-api" hidden></div>
              <div class="my-2" id="ai-code" hidden><div class="d-flex gap-2 align-items-center mb-1"><input class="form-control form-control-sm" id="ai-code-q" placeholder="${OB.t('Search file or function')}" aria-label="${OB.t('Search file or function')}"><span class="small text-body-secondary text-nowrap" id="ai-code-n"></span><button type="button" class="btn btn-sm btn-link p-0 text-nowrap" id="ai-code-clear">${OB.t('clear')}</button></div>
                <div class="picker-list" id="ai-code-list"></div></div>
              <div class="mb-3" id="ai-covers" hidden></div>
              <div class="row g-2 mb-2"><div class="col-6"><label class="form-label" for="ai-units">${OB.t('Units in this run')}</label><input type="number" min="1" max="2000" value="60" class="form-control form-control-sm" id="ai-units"></div></div>
              ${toggle('ai-verify', 'Verify vulnerabilities with requests to the target', true)}
              ${toggle('ai-again', 'Audit units again that already have a result', !!state.again)}
              <div id="ai-source-row">${toggle('ai-source', 'Include the loaded source folder (it is sent to the AI provider)', false)}</div></div></div>
            <div class="card mb-3" data-for="test advise"><div class="card-header"><span class="step">1</span>${OB.t('Targets')}</div><div class="card-body">
              <div class="form-check"><input class="form-check-input" type="radio" name="ai-scope" id="ai-s1" value="scope" ${form.scope === 'scope' ? 'checked' : ''}>
                <label class="form-check-label" for="ai-s1">${OB.t("Everything collected in Burp's target scope")} <span class="text-body-secondary small" id="ai-scope-n"></span></label></div>
              <div class="form-check mb-2"><input class="form-check-input" type="radio" name="ai-scope" id="ai-s2" value="pick" ${form.scope === 'pick' ? 'checked' : ''}>
                <label class="form-check-label" for="ai-s2">${OB.t('Selected endpoints only')}</label></div>
              <div id="ai-picker" hidden></div></div></div>
            <div class="card mb-3"><div class="card-header"><span class="step">2</span>${OB.t('Model')}</div><div class="card-body" id="ai-model">${OB.empty(OB.t('Checking…'))}</div></div>
            <div class="card mb-3"><div class="card-header"><span class="step">3</span>${OB.t('Instructions and limits')}</div><div class="card-body">
              <label class="form-label" for="ai-goal">${OB.t('What should it focus on? (optional)')}</label>
              <textarea class="form-control form-control-sm mb-2" id="ai-goal" rows="3" placeholder="${OB.t('Example: look for access to other users’ orders and for injection in the search. Accounts: alice is a normal user.')}"></textarea>
              <div class="row g-2 mb-2">
                <div class="col-6"><label class="form-label" for="ai-req">${OB.t('Request budget')}</label><input type="number" min="1" class="form-control form-control-sm" id="ai-req"></div>
                <div class="col-6"><label class="form-label" for="ai-min">${OB.t('Time limit (min)')}</label><input type="number" min="1" max="600" class="form-control form-control-sm" id="ai-min"></div></div>
              <div data-for="test">${toggle('ai-ext', 'Allow external tools (sqlmap, SSTImap, nuclei, ysoserial); their requests are not counted in the budget', true)}
              ${toggle('ai-destr', 'Allow destructive requests (DELETE, removal, logout)', false)}</div>
              ${toggle('ai-resume', 'Continue by itself when a usage limit of the AI account is over', OB.store.get('ai.resume', true))}
              ${toggle('ai-redact', 'Mask cookies, tokens and passwords before they reach the model', true)}
              <div class="alert alert-secondary small my-2 py-2" id="ai-notice"></div>
              <div class="form-check"><input class="form-check-input" type="checkbox" id="ai-auth"><label class="form-check-label" for="ai-auth">${OB.t('I am authorized to test these targets')}</label></div>
            </div></div>
            <div class="card mb-3"><div class="card-header">${OB.t('Automatic while browsing')}</div><div class="card-body" id="ai-watch"></div></div>
          </div>
          <div class="col-xl-7">
            <div class="card jobs-panel"><div class="card-header"><h2>${OB.t('AI runs')}</h2>
              <button class="btn btn-sm btn-outline-secondary ms-auto" id="ai-clear">${OB.t('Clear finished')}</button></div>
              <div class="jobs-panel-body" id="ai-runs"></div></div>
          </div>
        </div>
        <button class="btn btn-accent fab" id="ai-run" disabled>▶ ${OB.t('Run')}</button>`;
      picker = OB.picker(OB.$(el, '#ai-picker'), { preselect: state.ids || [], badges: (e) => (e.flags || []).filter((f) => ['idor-candidate', 'jwt', 'serialized'].includes(f)).map(OB.flagBadge).join(''), onChange: updateRun });
      cover.picker = OB.picker(OB.$(el, '#ai-api'), { preselect: only.endpointIds || [], badges: (e) => (cover.called && cover.called.has(e.id) ? `<span class="badge op-badge">${OB.t('in code')}</span>` : ''), onChange: updateRun });
      OB.$$(el, '[name="ai-part"]').forEach((x) => x.addEventListener('change', () => { cover.by = x.value; cover.preview = null; cover.asked = ''; updateRun(); }));
      OB.$(el, '#ai-code-list').addEventListener('change', chooseCode);
      OB.$(el, '#ai-code-q').addEventListener('input', (ev) => { cover.q = ev.target.value.trim().toLowerCase(); renderCode(); });
      OB.$(el, '#ai-code-clear').addEventListener('click', () => { cover.unitIds.clear(); renderCode(); updateRun(); });
      OB.$(el, '#ai-covers').addEventListener('click', (ev) => { const b = ev.target.closest('[data-open]'); if (b) OB.showCode(b.dataset.open, 0, 0, b.dataset.unit); });
      OB.$(el, '#ai-resume').addEventListener('change', (ev) => OB.store.set('ai.resume', ev.target.checked));
      const goal = OB.$(el, '#ai-goal');
      goal.value = state.goal || OB.store.get('ai.goal', '');
      goal.addEventListener('input', () => OB.store.set('ai.goal', goal.value));
      OB.$$(el, '[name="ai-scope"]').forEach((x) => x.addEventListener('change', () => { form.scope = x.value; updateRun(); }));
      ['#ai-auth', '#ai-verify', '#ai-again', '#ai-units', '#ai-source'].forEach((s) => OB.$(el, s).addEventListener('change', updateRun));
      OB.$(el, '.mode-tabs').addEventListener('click', (ev) => { const b = ev.target.closest('[data-mode]'); if (b) { form.mode = b.dataset.mode; updateRun(); } });
      OB.$(el, '#ai-watch').addEventListener('click', (ev) => { const b = ev.target.closest('[data-watch]'); if (b) toggleWatch(b.dataset.watch === '1'); });
      const box = OB.$(el, '#ai-model');
      box.addEventListener('click', async (ev) => {
        const b = ev.target.closest('[data-prov]');
        if (b) { form.provider = b.dataset.prov; renderModel(); renderWatch(); }
        if (ev.target.closest('[data-refresh]')) { ev.preventDefault(); try { await loadProviders(true); } catch (e) { OB.fail(e); } }
      });
      box.addEventListener('change', (ev) => {
        const v = ev.target.value, p = form.provider;
        if (ev.target.id === 'ai-m') {
          form.model[p] = v;
          form.custom[p] = !v;
          const m = model();
          if (m && !m.efforts.includes(form.effort[p])) form.effort[p] = m.efforts.includes('high') ? 'high' : '';
          // a model that only runs under one program gets it; one that does not offer the chosen program loses it
          if (m && p === 'codex' && m.programs.length && !m.programs.includes(form.program)) form.program = m.programs.includes('standard') ? '' : m.programs[0];
          renderModel();
          if (!v) OB.$(root, '#ai-custom').focus();
        }
        if (ev.target.id === 'ai-e') form.effort[p] = v;
        if (ev.target.id === 'ai-p') form.program = v;
      });
      box.addEventListener('input', (ev) => { if (ev.target.id === 'ai-custom') { form.model[form.provider] = ev.target.value.trim(); updateRun(); } });
      OB.$(el, '#ai-run').addEventListener('click', run);
      OB.$(el, '#ai-clear').addEventListener('click', async () => { if (await OB.deleteFinished('/api/ai/clear')) refresh(); });
      try {
        settings = await OB.api('/api/settings');
        if (!root) return;
        initForm();
        await Promise.all([loadEndpoints(), loadProviders(false)]);
      } catch (e) { OB.fail(e); }
      if (root) poll = OB.poller(refresh, 1200);
    },
    async onData() { if (root) try { await loadEndpoints(); } catch (e) { /* ignore */ } },
    unmount() { if (poll) poll.stop(); poll = null; root = null; },
  });
})();
