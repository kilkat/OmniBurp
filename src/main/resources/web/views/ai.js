/* AI orchestrator: Claude Code or Codex plans the test, picks tools and fuzz payloads, and reports what it proved. */
(function () {
  'use strict';
  const OB = window.OB;
  const SEVS = ['critical', 'high', 'medium', 'low', 'info'];
  const VENDOR = { claude: 'Anthropic', codex: 'OpenAI' };
  const PLAN_ICON = { done: '✓', in_progress: '●', pending: '○', skipped: '–' };
  let root = null, picker = null, poll = null, providers = [], settings = {}, inScope = 0;
  const form = { provider: 'claude', model: {}, effort: {}, program: '', scope: 'scope' };
  const runUi = {};   // per run: { seq, collapsed, open: Set of expanded tool calls }

  // ------------------------------------------------------------------ model form

  const prov = () => providers.find((p) => p.id === form.provider) || { id: form.provider, models: [] };
  const model = () => prov().models.find((m) => m.id === form.model[form.provider]);

  function choice(value, label, current) {
    return `<option value="${OB.esc(value)}" ${value === current ? 'selected' : ''}>${OB.esc(label)}</option>`;
  }

  function renderModel() {
    const p = prov(), m = model(), cur = form.model[p.id] || '';
    const cyber = p.models.filter((x) => x.cyber), other = p.models.filter((x) => !x.cyber);
    const opts = (l) => l.map((x) => choice(x.id, x.label + (x.label === x.id ? '' : ' · ' + x.id), cur)).join('');
    const programs = m && m.programs.length ? m.programs : ['standard', 'daybreak_blue', 'daybreak_red'];
    const status = !p.installed ? `<span class="badge text-bg-danger">${OB.t('not installed')}</span> <a href="#/settings">${OB.t('Settings')}</a>`
      : p.signedIn === false ? `<span class="badge text-bg-warning">${OB.t('not signed in')}</span> ${OB.t('Run once in a terminal:')} <code>${OB.esc(p.signIn)}</code>`
        : `<span class="badge text-bg-success">${p.signedIn ? OB.t('ready') : OB.t('installed')}</span>`;
    OB.$(root, '#ai-model').innerHTML = `
      <div class="btn-group w-100 mb-2" role="group">${providers.map((x) => `<button type="button" class="btn btn-sm ${x.id === p.id ? 'btn-accent' : 'btn-outline-secondary'}" data-prov="${x.id}" aria-pressed="${x.id === p.id}">${OB.esc(x.name)}</button>`).join('')}</div>
      <div class="small mb-2 d-flex gap-2 align-items-center flex-wrap">${status}
        <span class="text-body-secondary mono ellipsis" title="${OB.esc(p.path || '')}">${OB.esc(p.version || '')}</span>
        <a href="#" class="ms-auto" data-refresh="1">${OB.t('check again')}</a></div>
      <div class="row g-2">
        <div class="col-sm-8"><label class="form-label" for="ai-m">${OB.t('Model')}</label>
          <select class="form-select form-select-sm" id="ai-m">
            ${cyber.length ? `<optgroup label="${p.id === 'claude' ? OB.t('CVP (Cyber Verification Program)') : OB.t('Daybreak (cyber access)')}">${opts(cyber)}</optgroup>` : ''}
            ${other.length ? `<optgroup label="${OB.t('Other models')}">${opts(other)}</optgroup>` : ''}
            <option value="" ${m ? '' : 'selected'}>${OB.t('Enter a model id…')}</option></select></div>
        <div class="col-sm-4"><label class="form-label" for="ai-e">${OB.t('Effort')}</label>
          <select class="form-select form-select-sm" id="ai-e">${choice('', OB.t('default'), form.effort[p.id])}${(m ? m.efforts : ['low', 'medium', 'high', 'xhigh']).map((e) => choice(e, e, form.effort[p.id])).join('')}</select></div>
        ${m ? '' : `<div class="col-12"><input class="form-control form-control-sm mono" id="ai-custom" aria-label="${OB.t('Model')}" placeholder="${p.id === 'claude' ? 'claude-…' : 'gpt-…'}" value="${OB.esc(cur)}"></div>`}
        ${p.id === 'codex' ? `<div class="col-12"><label class="form-label" for="ai-p">${OB.t('Cyber access program')}</label>
          <select class="form-select form-select-sm" id="ai-p">${choice('', OB.t('account default'), form.program)}${programs.map((x) => choice(x, x, form.program)).join('')}</select></div>` : ''}
      </div>
      <div class="small text-body-secondary mt-2">${p.id === 'claude'
        ? OB.t('CVP has no model ids of its own: once Anthropic has verified your organization, these models refuse less security work.')
        : OB.t('With a ChatGPT sign-in, pick a GPT model here and the daybreak_blue program. gpt-daybreak-blue-latest needs an API key sign-in. OpenAI rejects runs the account has no access to.')}</div>`;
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
    const n = form.scope === 'scope' ? inScope : picker.selected().length, p = prov();
    const b = OB.$(root, '#ai-run');
    b.textContent = '▶ ' + OB.t('Start AI test on {t} endpoint(s)').replace('{t}', n);
    b.disabled = !n || !p.installed || p.signedIn === false || !form.model[p.id] || !OB.$(root, '#ai-auth').checked;
    OB.$(root, '#ai-picker').hidden = form.scope === 'scope';
    OB.$(root, '#ai-scope-n').textContent = OB.t('{n} endpoint(s) in scope').replace('{n}', inScope);
  }

  async function run() {
    const body = {
      provider: form.provider, model: form.model[form.provider], effort: form.effort[form.provider] || '', program: form.program,
      goal: OB.$(root, '#ai-goal').value, lang: OB.lang, authorized: OB.$(root, '#ai-auth').checked,
      maxRequests: Number(OB.$(root, '#ai-req').value), maxMinutes: Number(OB.$(root, '#ai-min').value),
      allowDestructive: OB.$(root, '#ai-destr').checked, allowExternal: OB.$(root, '#ai-ext').checked, redact: OB.$(root, '#ai-redact').checked,
    };
    if (form.scope !== 'scope') body.endpointIds = picker.selected();
    try {
      await OB.post('/api/ai/runs', body);
      OB.toast(OB.t('AI test started'), 'info');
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
    ['title', 'job_id', 'query', 'kind', 'value'].forEach((k) => { if (args[k]) parts.push(String(args[k])); });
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
      <div class="card-body p-2"><div data-p="note"></div><div data-p="plan"></div><div data-p="findings"></div><div data-p="summary"></div>
        <div class="form-label mt-2">${OB.t('Timeline')}</div><div class="ai-timeline" data-p="events"></div></div></div>`);
    el.querySelector('.card-header').addEventListener('click', (ev) => {
      if (ev.target.closest('button')) return;
      ui.collapsed = !ui.collapsed;
      el.classList.toggle('collapsed', ui.collapsed);
    });
    el.addEventListener('click', async (ev) => {
      const t = ev.target;
      const row = t.closest('tr[data-f]'), tool = t.closest('[data-ev]'), job = t.closest('[data-job-link]');
      if (row) {
        try { OB.showFinding(await OB.api(`/api/ai/runs/${r.id}/findings/${row.dataset.f}`)); } catch (e) { OB.fail(e); }
      } else if (tool) {
        const n = Number(tool.dataset.ev);
        if (ui.open.has(n)) ui.open.delete(n); else ui.open.add(n);
        const e = ui.events.get(n);
        tool.parentElement.innerHTML = eventHtml(e, ui);
      } else if (job) {
        ev.preventDefault();
        OB.go(job.dataset.jobLink.startsWith('scan') ? 'scanner' : 'fuzzer');
      } else if (t.closest('[data-cancel]')) {
        try { await OB.post(`/api/ai/runs/${r.id}/cancel`); refresh(); } catch (e) { OB.fail(e); }
      }
    });
    return el;
  }

  /** Updates one part of a card only when it changed, so selections and scroll positions survive polling. */
  function part(el, name, html) {
    const p = el.querySelector(`[data-p="${name}"]`);
    if (p._html !== html) { p._html = html; p.innerHTML = html; }
  }

  function render(el, r) {
    const active = r.status === 'running' || r.status === 'queued';
    const sev = {};
    r.findings.forEach((f) => { sev[f.severity] = (sev[f.severity] || 0) + 1; });
    const u = r.usage;
    part(el, 'head', `<span class="fw-semibold">${OB.esc(r.providerName)} · ${OB.esc(r.model)}</span>${r.program ? `<span class="badge op-badge">${OB.esc(r.program)}</span>` : ''}
      ${OB.jobBadge(r.status)} ${SEVS.filter((s) => sev[s]).map((s) => `<span class="sev-pill sev-${s}" title="${s}">${sev[s]}</span>`).join(' ')}
      <span class="ms-auto small text-body-secondary">${OB.fmt(r.requests)}/${OB.fmt(r.maxRequests)} ${OB.t('req')} · ${OB.dur(r.startedAt, r.finishedAt)}${u ? ` · ${OB.fmt(u.inputTokens + u.outputTokens)} ${OB.t('tokens')}${u.costUsd ? ` · $${u.costUsd.toFixed(2)}` : ''}` : ''}</span>
      ${active ? `<button class="btn btn-sm btn-outline-danger" data-cancel="1">${OB.t('Stop')}</button>` : ''}`);
    part(el, 'note', (r.error ? `<div class="alert alert-danger py-2 small mb-2">${OB.esc(r.error)}</div>` : '')
      + (r.limitReached ? `<div class="alert alert-warning py-1 px-2 small mb-2">${r.limitReached === 'time' ? OB.t('Stopped at the time limit; findings so far are kept.') : OB.t('The request budget was used up.')}</div>` : '')
      + (r.goal ? `<div class="small text-body-secondary mb-2">${OB.esc(r.goal)}</div>` : ''));
    part(el, 'plan', r.plan.length ? `<div class="form-label">${OB.t('Plan')}</div><ul class="ai-plan">${r.plan.map((s) => `<li class="${OB.esc(s.status)}"><span>${PLAN_ICON[s.status] || '○'}</span>${OB.esc(s.title)}</li>`).join('')}</ul>` : '');
    part(el, 'findings', r.findings.length ? `<div class="form-label mt-2">${OB.t('Findings')}</div><table class="table table-sm table-hover table-clickable" style="table-layout:fixed"><thead><tr>
      <th style="width:78px">${OB.t('Severity')}</th><th>${OB.t('Finding')}</th><th style="width:36%">${OB.t('Endpoint')}</th></tr></thead><tbody>${r.findings.map((f) => `<tr data-f="${OB.esc(f.id)}"><td>${OB.sevBadge(f.severity)}</td>
        <td class="ellip" title="${OB.esc(f.title)}">${OB.esc(f.title)} <span class="conf">${OB.esc(f.confidence)}</span></td>
        <td class="ellip mono small" title="${OB.esc(f.url || '')}">${f.method ? OB.esc(f.method) + ' ' : ''}${OB.esc(f.url || '')}</td></tr>`).join('')}</tbody></table>` : '');
    part(el, 'summary', r.summary && !active ? `<div class="form-label mt-2">${OB.t('Summary')}</div><div class="ai-summary">${markdown(r.summary)}</div>` : '');
  }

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

  async function refresh() {
    if (!root) return;
    const list = await OB.api('/api/ai/runs');
    if (!root) return;
    const box = OB.$(root, '#ai-runs');
    if (!list.length) { box.innerHTML = OB.empty(OB.t('Choose targets and a model, then start. The plan, every tool call and the proven findings appear here.')); return; }
    if (box.querySelector('.empty')) box.innerHTML = '';
    const ids = new Set(list.map((r) => r.id));
    OB.$$(box, '[data-run]').forEach((c) => { if (!ids.has(c.dataset.run)) c.remove(); });
    let prev = null;
    for (const r of list) {
      let el = box.querySelector(`[data-run="${r.id}"]`);
      const ui = runUi[r.id] = runUi[r.id] || { open: new Set(), collapsed: list.indexOf(r) > 0 };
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
  }

  // ------------------------------------------------------------------ view

  async function loadEndpoints() {
    const eps = (await OB.api('/api/endpoints')).items;
    if (!root) return;
    inScope = eps.filter((e) => e.inScope === true).length;
    picker.setItems(eps);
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
      const toggle = (id, label, on) => `<div class="form-check form-switch m-0"><input class="form-check-input" type="checkbox" id="${id}" ${on ? 'checked' : ''}><label class="form-check-label" for="${id}">${OB.t(label)}</label></div>`;
      el.innerHTML = `
        <div class="ob-page-head"><div><h1>${OB.t('AI orchestrator')}</h1><div class="sub">${OB.t('The model reads the collected traffic, plans the test, picks checks and fuzz payloads per endpoint, and reports only what it proved.')}</div></div></div>
        <div class="row g-3">
          <div class="col-xl-5">
            <div class="card mb-3"><div class="card-header"><span class="step">1</span>${OB.t('Targets')}</div><div class="card-body">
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
              ${toggle('ai-ext', 'Allow external tools (sqlmap, SSTImap, nuclei, ysoserial); their requests are not counted in the budget', true)}
              ${toggle('ai-destr', 'Allow destructive requests (DELETE, removal, logout)', false)}
              ${toggle('ai-redact', 'Mask cookies, tokens and passwords before they reach the model', true)}
              <div class="alert alert-secondary small my-2 py-2" id="ai-notice"></div>
              <div class="form-check"><input class="form-check-input" type="checkbox" id="ai-auth"><label class="form-check-label" for="ai-auth">${OB.t('I am authorized to test these targets')}</label></div>
            </div></div>
          </div>
          <div class="col-xl-7">
            <div class="card jobs-panel"><div class="card-header"><h2>${OB.t('AI runs')}</h2>
              <button class="btn btn-sm btn-outline-secondary ms-auto" id="ai-clear">${OB.t('Clear finished')}</button></div>
              <div class="jobs-panel-body" id="ai-runs"></div></div>
          </div>
        </div>
        <button class="btn btn-accent fab" id="ai-run" disabled>▶ ${OB.t('Run')}</button>`;
      picker = OB.picker(OB.$(el, '#ai-picker'), { preselect: state.ids || [], badges: (e) => (e.flags || []).filter((f) => ['idor-candidate', 'jwt', 'serialized'].includes(f)).map(OB.flagBadge).join(''), onChange: updateRun });
      const goal = OB.$(el, '#ai-goal');
      goal.value = OB.store.get('ai.goal', '');
      goal.addEventListener('input', () => OB.store.set('ai.goal', goal.value));
      OB.$$(el, '[name="ai-scope"]').forEach((x) => x.addEventListener('change', () => { form.scope = x.value; updateRun(); }));
      OB.$(el, '#ai-auth').addEventListener('change', updateRun);
      const box = OB.$(el, '#ai-model');
      box.addEventListener('click', async (ev) => {
        const b = ev.target.closest('[data-prov]');
        if (b) { form.provider = b.dataset.prov; renderModel(); }
        if (ev.target.closest('[data-refresh]')) { ev.preventDefault(); try { await loadProviders(true); } catch (e) { OB.fail(e); } }
      });
      box.addEventListener('change', (ev) => {
        const v = ev.target.value, p = form.provider;
        if (ev.target.id === 'ai-m') {
          form.model[p] = v;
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
      OB.$(el, '#ai-clear').addEventListener('click', async () => { try { await OB.post('/api/ai/clear'); refresh(); } catch (e) { OB.fail(e); } });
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
