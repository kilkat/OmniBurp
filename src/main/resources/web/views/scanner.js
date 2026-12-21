/* Scanner: pick targets, tick checks (grouped by vulnerability category), run, and triage merged findings. */
(function () {
  'use strict';
  const OB = window.OB;
  const SEVS = ['critical', 'high', 'medium', 'low', 'info'];
  const SEV_COLOR = { critical: '#7048e8', high: '#e03131', medium: '#f08c00', low: '#1c7ed6', info: '#868e96' };
  let root = null, picker = null, poll = null, catalog = [], applies = {}, sessions = [];
  let selected = new Set(), options = {}, openOpts = {}, allCollapsed = false;
  const jobUi = {};   // per job: { sig, severity, check, q, log }

  // ------------------------------------------------------------------ check list

  function defaults(c) {
    const o = {};
    (c.options || []).forEach((s) => { o[s.key] = s.def; });
    return o;
  }

  function optionInput(c, s) {
    const v = options[c.id][s.key];
    const id = `opt-${c.id}-${s.key}`;
    const help = s.help ? `<div class="form-text small mt-0">${OB.esc(s.help)}</div>` : '';
    const attr = `data-check="${c.id}" data-key="${s.key}" data-type="${s.type}"`;
    switch (s.type) {
      case 'bool':
        return `<div class="col-12"><div class="form-check form-switch m-0"><input class="form-check-input" type="checkbox" id="${id}" ${attr} ${v ? 'checked' : ''}>
          <label class="form-check-label small" for="${id}">${OB.esc(s.label)}</label></div>${help}</div>`;
      case 'number':
        return `<div class="col-6"><div class="form-label">${OB.esc(s.label)}</div><input type="number" step="any" class="form-control form-control-sm" id="${id}" ${attr} value="${OB.esc(v)}">${help}</div>`;
      case 'select':
        return `<div class="col-6"><div class="form-label">${OB.esc(s.label)}</div><select class="form-select form-select-sm" id="${id}" ${attr}>
          ${s.choices.map((ch) => `<option value="${OB.esc(ch.value)}" ${String(ch.value) === String(v) ? 'selected' : ''}>${OB.esc(ch.label)}</option>`).join('')}</select>${help}</div>`;
      case 'multi':
        return `<div class="col-12"><div class="form-label">${OB.esc(s.label)}</div>${s.choices.map((ch) => `<div class="form-check form-check-inline">
          <input class="form-check-input" type="checkbox" ${attr} value="${OB.esc(ch.value)}" ${(v || []).includes(ch.value) ? 'checked' : ''}>
          <label class="form-check-label small">${OB.esc(ch.label)}</label></div>`).join('')}${help}</div>`;
      case 'textarea':
        return `<div class="col-12"><div class="form-label">${OB.esc(s.label)}</div><textarea class="form-control form-control-sm mono" rows="2" id="${id}" ${attr}>${OB.esc(v || '')}</textarea>${help}</div>`;
      default:
        return `<div class="col-12"><div class="form-label">${OB.esc(s.label)}</div><input class="form-control form-control-sm" id="${id}" ${attr} value="${OB.esc(v || '')}">${help}</div>`;
    }
  }

  function renderChecks() {
    const box = OB.$(root, '#sc-checks');
    const nTargets = picker ? picker.selected().length : 0;
    const groups = {};
    catalog.forEach((c) => { (groups[c.category] = groups[c.category] || []).push(c); });
    box.innerHTML = Object.entries(groups).map(([cat, list]) => `<div class="check-group">
        <div class="check-group-title">${OB.esc(OB.t(cat))}</div>
        ${list.map((c) => {
          const on = selected.has(c.id) && c.available;
          const n = applies[c.id];
          const tool = c.engine !== 'built-in';
          return `<div class="check-row ${on ? 'on' : ''} ${c.available ? '' : 'disabled'}" data-check="${c.id}">
            <div class="d-flex align-items-center gap-2">
              <input class="form-check-input m-0" type="checkbox" data-toggle="${c.id}" ${on ? 'checked' : ''} ${c.available ? '' : 'disabled'}>
              <span class="fw-semibold">${OB.esc(c.name)}</span>
              <span class="badge engine ${tool ? 'engine-tool' : 'engine-builtin'}">${OB.esc(c.engine)}</span>
              <span class="ms-auto small text-body-secondary text-nowrap">${nTargets && n !== undefined ? `${n}/${nTargets} applicable` : ''}</span>
              ${(c.options || []).length || c.id === 'idor' ? `<button class="btn btn-sm btn-link p-0 text-decoration-none" data-opts="${c.id}">${openOpts[c.id] ? OB.t('options') + ' ▴' : OB.t('options') + ' ▾'}</button>` : ''}
            </div>
            <div class="desc">${OB.esc(c.description)}</div>
            ${c.available ? '' : `<div class="small text-warning mt-1">${OB.esc(c.unavailable)} · <a href="#/settings">Settings</a></div>`}
            ${openOpts[c.id] ? `<div class="opts"><div class="row g-2">${(c.options || []).map((s) => optionInput(c, s)).join('')}
              ${c.id === 'idor' ? `<div class="col-12 d-flex align-items-center gap-2"><span class="small">${sessions.length} session(s): ${sessions.map((s) => OB.esc(s.name)).join(', ')}</span>
                <button class="btn btn-sm btn-outline-secondary ms-auto" data-sessions="1">Manage sessions</button></div>` : ''}</div></div>` : ''}
          </div>`;
        }).join('')}</div>`).join('');
    updateRun();
  }

  function readOption(input) {
    const c = input.dataset.check, k = input.dataset.key, t = input.dataset.type;
    if (t === 'multi') {
      options[c][k] = OB.$$(root, `input[data-check="${c}"][data-key="${k}"]`).filter((x) => x.checked).map((x) => x.value);
    } else if (t === 'bool') options[c][k] = input.checked;
    else if (t === 'number') options[c][k] = input.value === '' ? null : Number(input.value);
    else options[c][k] = input.value;
    OB.store.set('scan.options', options);
  }

  function updateRun() {
    const n = catalog.filter((c) => selected.has(c.id) && c.available).length;
    const t = picker ? picker.selected().length : 0;
    const btn = OB.$(root, '#sc-run');
    btn.textContent = '▶ ' + OB.t('Run {n} check(s) on {t} endpoint(s)').replace('{n}', n).replace('{t}', t);
    btn.disabled = !n || !t;
    OB.$(root, '#sc-count').textContent = OB.t('{n} selected').replace('{n}', n);
  }

  let applyTimer = null;
  function refreshApplicability() {
    clearTimeout(applyTimer);
    applyTimer = setTimeout(async () => {
      const ids = picker.selected();
      if (!ids.length) { applies = {}; renderChecks(); return; }
      try { applies = await OB.post('/api/scan/applicability', { endpointIds: ids }); } catch (e) { applies = {}; }
      if (root) renderChecks();
    }, 250);
  }

  function preset(kind) {
    selected = new Set(catalog.filter((c) => c.available && (kind === 'all' || (kind === 'builtin' && c.engine === 'built-in'))).map((c) => c.id));
    OB.store.set('scan.checks', Array.from(selected));
    renderChecks();
  }

  async function run() {
    const body = {
      endpointIds: picker.selected(),
      checks: catalog.filter((c) => selected.has(c.id) && c.available).map((c) => c.id),
      options: {},
    };
    body.checks.forEach((id) => { body.options[id] = options[id]; });
    if (!body.endpointIds.length) return OB.toast(OB.t('Select at least one target endpoint'), 'warning');
    if (!body.checks.length) return OB.toast(OB.t('Tick at least one check'), 'warning');
    try {
      await OB.post('/api/scan/jobs', body);
      OB.toast(OB.t('Scan started'), 'info');
      refreshJobs();
    } catch (e) { OB.fail(e); }
  }

  // ------------------------------------------------------------------ sessions (used by the IDOR check)

  async function loadSessions() {
    try { sessions = await OB.api('/api/rbac/sessions'); } catch (e) { sessions = []; }
    const idor = catalog.find((c) => c.id === 'idor');
    if (idor) {
      try { catalog = await OB.api('/api/scan/checks'); } catch (e) { /* keep */ }
      catalog.forEach((c) => { options[c.id] = Object.assign(defaults(c), options[c.id] || {}); });
    }
  }

  function sessionsModal() {
    let editing = null;
    const body = OB.modal('Sessions (auth contexts for IDOR replay)', `
      <div class="row g-3"><div class="col-lg-6"><div id="ss-list"></div></div>
      <div class="col-lg-6"><div class="row g-2">
        <div class="col-7"><div class="form-label">Name</div><input class="form-control" id="ss-name" placeholder="e.g. bob (user)"></div>
        <div class="col-5"><div class="form-label">Privilege</div><select class="form-select" id="ss-priv"><option value="1">user (1)</option><option value="2">admin (2)</option><option value="3">super admin (3)</option><option value="0">guest (0)</option></select></div>
        <div class="col-12"><div class="form-label">Auth headers (one per line)</div><textarea class="form-control mono" rows="4" id="ss-headers" placeholder="Cookie: session=...&#10;Authorization: Bearer eyJ..."></textarea></div>
        <div class="col-12 d-flex gap-2"><button class="btn btn-sm btn-accent" id="ss-save">Add session</button><button class="btn btn-sm btn-outline-secondary" id="ss-new">New</button></div>
        <div class="col-12 small text-body-secondary">The built-in <b>anonymous</b> session strips auth headers and session cookies. Owner = the captured request unless chosen in the IDOR options.</div>
      </div></div></div>`);
    const $ = (s) => body.querySelector(s);
    const edit = (s) => {
      editing = s ? s.id : null;
      $('#ss-name').value = s ? s.name : '';
      $('#ss-priv').value = s ? s.privilege : 1;
      $('#ss-headers').value = s ? (s.headers || []).map((h) => h.name + ': ' + h.value).join('\n') : '';
      $('#ss-save').textContent = s ? 'Update session' : 'Add session';
    };
    const list = () => {
      $('#ss-list').innerHTML = sessions.map((s) => `<div class="d-flex align-items-center gap-2 py-1 border-bottom" data-sid="${OB.esc(s.id)}">
        <span class="badge text-bg-${s.anonymous ? 'secondary' : s.privilege >= 2 ? 'danger' : 'primary'}">${s.privilege}</span>
        <span class="fw-semibold">${OB.esc(s.name)}</span>
        <span class="small text-body-secondary ellipsis" style="max-width:200px">${s.anonymous ? 'no credentials' : OB.esc((s.headers || []).map((h) => h.name).join(', '))}</span>
        ${s.anonymous ? '' : '<button class="btn btn-sm btn-link ms-auto p-0" data-a="edit">edit</button><button class="btn btn-sm btn-link text-danger p-0" data-a="del">delete</button>'}</div>`).join('');
    };
    list();
    $('#ss-new').addEventListener('click', () => edit(null));
    $('#ss-save').addEventListener('click', async () => {
      const b = { id: editing, name: $('#ss-name').value.trim(), privilege: Number($('#ss-priv').value), headersText: $('#ss-headers').value };
      if (!b.name) return OB.toast('Give the session a name', 'warning');
      try { await OB.post('/api/rbac/sessions', b); await loadSessions(); list(); edit(null); if (root) renderChecks(); OB.toast('Session saved', 'success'); } catch (e) { OB.fail(e); }
    });
    $('#ss-list').addEventListener('click', async (ev) => {
      const a = ev.target.closest('[data-a]');
      if (!a) return;
      const sid = a.closest('[data-sid]').dataset.sid;
      if (a.dataset.a === 'edit') edit(sessions.find((s) => s.id === sid));
      if (a.dataset.a === 'del') {
        try { await OB.api('/api/rbac/sessions/' + encodeURIComponent(sid), { method: 'DELETE' }); await loadSessions(); list(); if (root) renderChecks(); } catch (e) { OB.fail(e); }
      }
    });
  }

  // ------------------------------------------------------------------ jobs & findings

  function sevPills(sev) {
    return SEVS.filter((s) => sev && sev[s]).map((s) => `<span class="sev-pill" style="background:${SEV_COLOR[s]}" title="${s}">${sev[s]}</span>`).join(' ');
  }

  function findingsTable(job) {
    const items = job.items || [];
    if (!items.length) return OB.empty(job.status === 'running' || job.status === 'queued' ? OB.t('Scanning… findings appear here as they are confirmed.') : OB.t('No findings.'));
    return `<table class="table table-sm table-hover table-clickable" style="table-layout:fixed"><thead><tr>
      <th style="width:78px">${OB.t('Severity')}</th><th>${OB.t('Finding')}</th><th style="width:30%">${OB.t('Endpoint')}</th><th style="width:17%">${OB.t('Where')}</th><th style="width:16%">${OB.t('Check')}</th></tr></thead><tbody>
      ${items.map((f) => `<tr data-f="${OB.esc(f.id)}">
        <td>${OB.sevBadge(f.severity)}</td>
        <td class="ellip" title="${OB.esc(f.title)}">${OB.esc(f.title)} <span class="conf">${OB.esc(f.confidence)}</span></td>
        <td class="ellip mono small" title="${OB.esc(f.url || '')}">${f.method ? OB.esc(f.method) + ' ' : ''}${OB.esc(f.url || f.host || '')}</td>
        <td class="ellip mono small" title="${OB.esc(f.location || '')}">${OB.esc(f.location || '')}</td>
        <td class="ellip small">${OB.esc(f.checkName)}</td></tr>`).join('')}</tbody></table>`;
  }

  function jobCard(job) {
    const ui = jobUi[job.id];
    const active = job.status === 'running' || job.status === 'queued';
    const el = OB.el(`<div class="card job-card ${ui.collapsed ? 'collapsed' : ''}" data-job="${job.id}">
      <div class="card-header d-flex align-items-center gap-2 flex-wrap">
        <span class="job-caret">▾</span>
        <span class="fw-semibold">${OB.esc(job.label)}</span> ${OB.jobBadge(job.status)} ${sevPills(job.severities)}
        <span class="ms-auto small text-body-secondary">${job.requests} ${OB.t('req')} · ${OB.dur(job.startedAt, job.finishedAt)} · ${OB.ago(job.createdAt)}</span>
        ${active ? `<button class="btn btn-sm btn-outline-danger" data-a="cancel">${OB.t('Cancel')}</button>` : ''}
      </div>
      <div class="card-body p-2">
        ${job.error ? `<div class="alert alert-danger py-2 small mb-2">${OB.esc(job.error)}</div>` : ''}
        ${(job.warnings || []).map((w) => `<div class="alert alert-warning py-1 px-2 small mb-2">${OB.esc(w)}</div>`).join('')}
        <div class="mb-2">${(job.checks || []).map((c) => `<span class="check-chip ${c.status}" title="${OB.esc(c.error || c.note || '')}">
          <span class="dot"></span>${OB.esc(c.name)} · ${c.status === 'running' ? `${c.done}/${c.targets}` : c.status}${c.findings ? ` · <b>${c.findings}</b>` : ''}</span>`).join('')}</div>
        <div class="d-flex gap-2 mb-2 align-items-center flex-wrap">
          <select class="form-select form-select-sm" style="width:auto" data-a="sev"><option value="">${OB.t('All severities')}</option>${SEVS.map((s) => `<option value="${s}" ${ui.severity === s ? 'selected' : ''}>${s}</option>`).join('')}</select>
          <select class="form-select form-select-sm" style="width:auto" data-a="check"><option value="">${OB.t('All checks')}</option>${(job.checks || []).map((c) => `<option value="${c.id}" ${ui.check === c.id ? 'selected' : ''}>${OB.esc(c.name)}</option>`).join('')}</select>
          <input class="form-control form-control-sm" style="max-width:200px" placeholder="${OB.t('Search findings')}" data-a="q" value="${OB.esc(ui.q || '')}">
          <button class="btn btn-sm btn-outline-secondary ms-auto" data-a="log">${ui.log ? OB.t('Hide log') : OB.t('Show log')}</button>
        </div>
        <div data-a="logbox" ${ui.log ? '' : 'hidden'}>
          ${(job.commands || []).length ? `<div class="form-label">${OB.t('Commands')}</div>${OB.raw(job.commands.join('\n'))}` : ''}
          <div class="form-label mt-2">${OB.t('Log (tail)')}</div>${OB.raw((job.log || []).slice(-200).join('\n'))}</div>
        <div class="results-wrap mt-2" data-a="findings">${findingsTable(job)}</div>
      </div></div>`);
    el.querySelector('.card-header').addEventListener('click', (ev) => {
      if (ev.target.closest('button, input, a, select, label')) return;
      ui.collapsed = !ui.collapsed;
      el.classList.toggle('collapsed', ui.collapsed);
    });
    el.addEventListener('click', async (ev) => {
      const tr = ev.target.closest('tr[data-f]');
      if (tr) return showFinding(job.id, tr.dataset.f);
      const a = ev.target.closest('[data-a]');
      if (!a) return;
      if (a.dataset.a === 'cancel') {
        try { await OB.post(`/api/scan/jobs/${job.id}/cancel`); refreshJobs(); } catch (e) { OB.fail(e); }
      } else if (a.dataset.a === 'log') {
        ui.log = !ui.log;
        el.querySelector('[data-a="logbox"]').hidden = !ui.log;
        a.textContent = ui.log ? OB.t('Hide log') : OB.t('Show log');
      }
    });
    el.addEventListener('change', (ev) => {
      const a = ev.target.closest('[data-a]');
      if (!a) return;
      if (a.dataset.a === 'sev') ui.severity = a.value;
      if (a.dataset.a === 'check') ui.check = a.value;
      ui.sig = null;
      refreshJobs();
    });
    let t = null;
    el.querySelector('[data-a="q"]').addEventListener('input', (ev) => {
      ui.q = ev.target.value;
      clearTimeout(t);
      t = setTimeout(() => { ui.sig = null; refreshJobs(); }, 300);
    });
    return el;
  }

  async function showFinding(jobId, fid) {
    let f;
    try { f = await OB.api(`/api/scan/jobs/${jobId}/findings/${fid}`); } catch (e) { return OB.fail(e); }
    const extra = f.extra ? Object.entries(f.extra).map(([k, v]) => `<dt>${OB.esc(k)}</dt><dd class="mono small">${OB.esc(v)}</dd>`).join('') : '';
    OB.modal(`${f.severity.toUpperCase()} · ${f.title}`, `
      <dl class="kv mb-2">
        <dt>Check</dt><dd>${OB.esc(f.checkName)} <span class="text-body-secondary">(${OB.esc(f.category)})</span> · confidence <b>${OB.esc(f.confidence)}</b></dd>
        ${f.url ? `<dt>URL</dt><dd class="mono small">${f.method ? OB.esc(f.method) + ' ' : ''}${OB.esc(f.url)}</dd>` : ''}
        ${f.location ? `<dt>Where</dt><dd class="mono small">${OB.esc(f.location)}</dd>` : ''}
        ${f.payload ? `<dt>Payload</dt><dd class="mono small">${OB.esc(f.payload)}</dd>` : ''}
        ${extra}</dl>
      ${f.detail ? `<div class="mb-2">${OB.esc(f.detail).replace(/\n/g, '<br>')}</div>` : ''}
      ${f.evidence ? `<div class="form-label">Evidence</div>${OB.raw(f.evidence)}` : ''}
      ${f.remediation ? `<div class="alert alert-secondary small mt-2 mb-2"><b>Remediation:</b> ${OB.esc(f.remediation)}</div>` : ''}
      ${f.endpointId ? `<div class="d-flex gap-2 mb-2"><button class="btn btn-sm btn-outline-secondary" id="sf-ep">Open endpoint</button>
        <button class="btn btn-sm btn-outline-secondary" id="sf-fuzz">Fuzz this endpoint</button></div>` : ''}
      ${f.request || f.response ? OB.reqResp(f.request || '', f.response || '') : ''}`);
    const body = document.getElementById('ob-modal-body');
    const close = () => bootstrap.Modal.getInstance(document.getElementById('ob-modal')).hide();
    const ep = body.querySelector('#sf-ep');
    if (ep) ep.addEventListener('click', () => { close(); OB.go('endpoints', { id: f.endpointId }); });
    const fz = body.querySelector('#sf-fuzz');
    if (fz) fz.addEventListener('click', () => { close(); OB.go('fuzzer', { ids: [f.endpointId] }); });
  }

  async function refreshJobs() {
    if (!root) return;
    const box = OB.$(root, '#sc-jobs');
    const list = await OB.api('/api/scan/jobs');
    if (!root) return;
    if (!list.length) { box.innerHTML = OB.empty(OB.t('Select targets, tick checks and press Run. Findings from every check are merged here.')); return; }
    if (box.querySelector('.empty')) box.innerHTML = '';
    const present = new Set(list.map((j) => j.id));
    OB.$$(box, '[data-job]').forEach((c) => { if (!present.has(c.dataset.job)) c.remove(); });
    let prev = null;
    for (const s of list) {
      const ui = (jobUi[s.id] = jobUi[s.id] || {});
      const sig = [s.status, s.findings, s.requests, (s.warnings || []).length, (s.checks || []).map((c) => c.status + c.done + c.findings).join()].join('|');
      let el = box.querySelector(`[data-job="${s.id}"]`);
      const typing = el && el.contains(document.activeElement) && document.activeElement.tagName === 'INPUT';
      if (!el || ui.sig !== sig) {
        if (typing && el) { prev = el; continue; }
        const qs = new URLSearchParams({ severity: ui.severity || '', check: ui.check || '', q: ui.q || '' });
        const job = await OB.api(`/api/scan/jobs/${s.id}?${qs}`);
        if (!root) return;
        const fresh = jobCard(job);
        if (el) {
          const wrap = el.querySelector('[data-a="findings"]');
          const top = wrap ? wrap.scrollTop : 0;
          el.replaceWith(fresh);
          fresh.querySelector('[data-a="findings"]').scrollTop = top;
        } else if (prev) prev.after(fresh); else box.prepend(fresh);
        el = fresh;
        ui.sig = sig;
      }
      prev = el;
    }
  }

  // ------------------------------------------------------------------ view

  OB.register('scanner', {
    title: 'Scanner',
    async mount(el, state) {
      root = el;
      allCollapsed = false;
      el.innerHTML = `
        <div class="ob-page-head"><div><h1>${OB.t('Scanner')}</h1><div class="sub">${OB.t('Tick the checks to run — built-in probes and external tools share one findings list. New checks appear here automatically.')}</div></div></div>
        <div class="row g-3">
          <div class="col-xl-5">
            <div class="card mb-3"><div class="card-header"><span class="step">1</span>${OB.t('Targets')}</div><div class="card-body" id="sc-picker"></div></div>
            <div class="card mb-3"><div class="card-header d-flex align-items-center gap-2"><span><span class="step">2</span>${OB.t('Checks')}</span>
              <span class="small text-body-secondary" id="sc-count"></span>
              <div class="ms-auto btn-group btn-group-sm"><button class="btn btn-outline-secondary" data-preset="builtin">${OB.t('Built-in')}</button>
                <button class="btn btn-outline-secondary" data-preset="all">${OB.t('All available')}</button><button class="btn btn-outline-secondary" data-preset="none">${OB.t('None')}</button></div></div>
              <div class="card-body" id="sc-checks">${OB.empty(OB.t('Loading checks…'))}</div></div>
          </div>
          <div class="col-xl-7">
            <div class="card jobs-panel">
              <div class="card-header"><h2>${OB.t('Jobs')}</h2>
                <div class="ms-auto d-flex gap-2">
                  <button class="btn btn-sm btn-outline-secondary" id="sc-collapse">${OB.t('Collapse all')}</button>
                  <button class="btn btn-sm btn-outline-secondary" id="sc-clear">${OB.t('Clear finished scans')}</button>
                </div></div>
              <div class="jobs-panel-body" id="sc-jobs"></div>
            </div>
          </div>
        </div>
        <button class="btn btn-accent fab" id="sc-run" disabled>▶ ${OB.t('Run')}</button>`;
      picker = OB.picker(OB.$(el, '#sc-picker'), {
        preselect: state.ids || [],
        badges: (e) => (e.flags || []).filter((f) => ['idor-candidate', 'jwt', 'serialized', 'encoded', 'external'].includes(f)).map(OB.flagBadge).join(''),
        onChange: () => { updateRun(); refreshApplicability(); },
      });
      const checksBox = OB.$(el, '#sc-checks');
      checksBox.addEventListener('change', (ev) => {
        const t = ev.target;
        if (t.dataset.toggle) {
          if (t.checked) selected.add(t.dataset.toggle); else selected.delete(t.dataset.toggle);
          OB.store.set('scan.checks', Array.from(selected));
          renderChecks();
        } else if (t.dataset.check && t.dataset.key) readOption(t);
      });
      checksBox.addEventListener('input', (ev) => {
        const t = ev.target;
        if (t.dataset.check && t.dataset.key && (t.tagName === 'TEXTAREA' || t.type === 'text' || t.type === 'number')) readOption(t);
      });
      checksBox.addEventListener('click', (ev) => {
        const o = ev.target.closest('[data-opts]');
        if (o) { openOpts[o.dataset.opts] = !openOpts[o.dataset.opts]; renderChecks(); return; }
        if (ev.target.closest('[data-sessions]')) sessionsModal();
      });
      OB.$$(el, '[data-preset]').forEach((b) => b.addEventListener('click', () => preset(b.dataset.preset)));
      OB.$(el, '#sc-run').addEventListener('click', run);
      OB.$(el, '#sc-clear').addEventListener('click', async () => { try { await OB.post('/api/scan/jobs/clear'); refreshJobs(); } catch (e) { OB.fail(e); } });
      OB.$(el, '#sc-collapse').addEventListener('click', () => {
        allCollapsed = !allCollapsed;
        OB.$$(root, '#sc-jobs .job-card').forEach((c) => {
          (jobUi[c.dataset.job] = jobUi[c.dataset.job] || {}).collapsed = allCollapsed;
          c.classList.toggle('collapsed', allCollapsed);
        });
        OB.$(root, '#sc-collapse').textContent = allCollapsed ? OB.t('Expand all') : OB.t('Collapse all');
      });
      try {
        const [eps, cat] = await Promise.all([OB.api('/api/endpoints'), OB.api('/api/scan/checks')]);
        catalog = cat;
        const savedOpts = OB.store.get('scan.options', {});
        catalog.forEach((c) => { options[c.id] = Object.assign(defaults(c), savedOpts[c.id] || {}); });
        const saved = OB.store.get('scan.checks', null);
        selected = new Set(saved || catalog.filter((c) => c.available && c.engine === 'built-in').map((c) => c.id));
        await loadSessions();
        picker.setItems(eps.items);
        renderChecks();
        refreshApplicability();
      } catch (e) { OB.fail(e); }
      poll = OB.poller(refreshJobs, 1500);
    },
    async onData() { if (root) try { picker.setItems((await OB.api('/api/endpoints')).items); } catch (e) { /* ignore */ } },
    unmount() { if (poll) poll.stop(); root = null; },
  });
})();
