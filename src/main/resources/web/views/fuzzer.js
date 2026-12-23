/* Fuzzer: pick targets and insertion points from collected traffic, generate payloads, run ffuf via Burp. */
(function () {
  'use strict';
  const OB = window.OB;
  let root = null, picker = null, poll = null;
  let pointsByEndpoint = {};       // endpointId -> [insertion points]
  let chosenPoints = new Set();
  let allCollapsed = false;
  let history = null;
  const opened = Date.now();       // results of earlier sessions start collapsed
  const jobState = {};             // jobId -> { all: bool, q: string, collapsed: bool }

  function payloadSpec() {
    const type = OB.$(root, 'input[name="fz-ptype"]:checked').value;
    return {
      type,
      wordlists: OB.$$(root, '.fz-wl:checked').map((c) => c.value),
      custom: OB.$(root, '#fz-custom').value,
      charset: OB.$(root, '#fz-charset').value,
      minLength: Number(OB.$(root, '#fz-min').value || 1),
      maxLength: Number(OB.$(root, '#fz-max').value || 1),
      expression: OB.$(root, '#fz-expr').value,
      sets: type === 'SMART' ? OB.$$(root, '.fz-set:checked').map((c) => c.value) : [],
    };
  }

  function rules() {
    const v = (id) => OB.$(root, id).value.trim();
    return {
      matchStatus: v('#fz-mc'), matchSize: v('#fz-ms'), matchRegex: v('#fz-mr'),
      filterStatus: v('#fz-fc'), filterSize: v('#fz-fs'), filterRegex: v('#fz-fr'),
      autoCalibrate: OB.$(root, '#fz-ac').checked,
    };
  }

  function syncPayloadType() {
    const type = OB.$(root, 'input[name="fz-ptype"]:checked').value;
    ['DICTIONARY', 'BRUTE', 'EXPRESSION', 'SMART'].forEach((t) => { OB.$(root, '#fz-p-' + t).hidden = t !== type; });
    if (type === 'SMART') OB.$(root, '#fz-mode').value = 'sniper';
    renderPreview();
  }

  async function loadPoints(ids) {
    const missing = ids.filter((id) => !pointsByEndpoint[id]);
    await Promise.all(missing.map(async (id) => {
      try { pointsByEndpoint[id] = await OB.api('/api/endpoints/' + encodeURIComponent(id) + '/insertion-points'); } catch (e) { pointsByEndpoint[id] = []; }
    }));
    renderPoints(ids);
  }

  function renderPoints(ids) {
    const box = OB.$(root, '#fz-points');
    if (!ids.length) { box.innerHTML = OB.empty(OB.t('Select one or more targets first.')); renderPreview(); return; }
    const union = new Map();
    ids.forEach((id) => (pointsByEndpoint[id] || []).forEach((p) => {
      const u = union.get(p.key) || { ...p, count: 0 };
      u.count++;
      union.set(p.key, u);
    }));
    const keys = new Set(union.keys());
    Array.from(chosenPoints).forEach((k) => { if (!keys.has(k)) chosenPoints.delete(k); });
    if (!union.size) { box.innerHTML = OB.empty(OB.t('No insertion points found on the selected endpoints.')); renderPreview(); return; }
    const order = ['PATH', 'QUERY', 'BODY', 'COOKIE', 'HEADER'];
    const list = Array.from(union.values()).sort((a, b) => order.indexOf(a.location) - order.indexOf(b.location) || (b.idLike - a.idLike));
    box.innerHTML = `<div class="picker-list" style="max-height:240px">${list.map((p) => `
      <label class="picker-row" data-key="${OB.esc(p.key)}">
        <input class="form-check-input" type="checkbox" ${chosenPoints.has(p.key) ? 'checked' : ''}>
        <span class="badge text-bg-secondary" style="min-width:58px">${p.location.toLowerCase()}</span>
        <div class="path"><span class="ellipsis mono" title="${OB.esc(p.name)}">${OB.esc(p.name)}</span>
          <span class="host ellipsis" title="${OB.esc(p.original)}">= ${OB.esc(p.original)}</span></div>
        ${p.idLike ? '<span class="badge flag flag-idor-candidate">id</span>' : ''}
        ${ids.length > 1 ? `<span class="small text-body-secondary">${p.count}/${ids.length}</span>` : ''}
      </label>`).join('')}</div>`;
    renderPreview();
  }

  async function renderPreview() {
    const pre = OB.$(root, '#fz-preview');
    const ids = picker.selected();
    if (!ids.length || !chosenPoints.size) { pre.innerHTML = `<span class="text-body-secondary">${OB.t('Choose a target and at least one insertion point.')}</span>`; return; }
    try {
      const r = await OB.post('/api/endpoints/' + encodeURIComponent(ids[0]) + '/preview', { points: Array.from(chosenPoints) });
      pre.innerHTML = OB.esc(r.template).split('${fuzz}').join('<mark class="fz">${fuzz}</mark>');
    } catch (e) { pre.textContent = OB.tx(e.message); }
    // The attack mode stays selectable with a single point; the backend runs 0–1 points as sniper
    // regardless, so there is no reason to lock the control (previously it was disabled < 2 points).
    const n = chosenPoints.size;
    const mode = OB.$(root, '#fz-mode');
    const smart = OB.$(root, 'input[name="fz-ptype"]:checked').value === 'SMART';
    mode.disabled = n < 1 || smart;
    const note = OB.$(root, '#fz-mode-note');
    if (note) note.textContent = smart ? OB.t('Smart payloads run one point at a time.') : n < 2 ? OB.t('A single point runs as sniper.') : '';
  }

  async function previewPayloads() {
    try {
      const spec = payloadSpec();
      if (spec.type === 'SMART') {
        const id = picker.selected()[0];
        if (!id || !chosenPoints.size) { OB.toast(OB.t('Choose a target and at least one insertion point.'), 'warning'); return; }
        const pts = await OB.post('/api/fuzz/smart/preview', { endpointId: id, points: Array.from(chosenPoints), sets: spec.sets });
        OB.$(root, '#fz-pcount').innerHTML = pts.map((p) => `<div class="small"><span class="mono">${OB.esc(p.point)}</span> <span class="badge text-bg-success">${p.count}</span> ${OB.esc(p.sets.join(', '))}</div>`).join('');
        return;
      }
      const r = await OB.post('/api/payloads/preview', payloadSpec());
      OB.$(root, '#fz-pcount').innerHTML = `<span class="badge text-bg-success">${OB.t('{n} payloads').replace('{n}', OB.fmt(r.count))}</span> <span class="mono small text-body-secondary">${OB.esc(r.sample.slice(0, 12).join(', '))}${r.count > 12 ? ', …' : ''}</span>`;
    } catch (e) { OB.$(root, '#fz-pcount').innerHTML = `<span class="text-danger small">${OB.esc(OB.tx(e.message))}</span>`; }
  }

  async function run() {
    const body = {
      endpointIds: picker.selected(),
      points: Array.from(chosenPoints),
      mode: OB.$(root, '#fz-mode').value,
      payload: payloadSpec(),
      rules: rules(),
    };
    const t = OB.$(root, '#fz-threads').value, rt = OB.$(root, '#fz-rate').value;
    if (t) body.threads = Number(t);
    if (rt) body.rate = Number(rt);
    if (!body.endpointIds.length) return OB.toast(OB.t('Select at least one target endpoint'), 'warning');
    if (!body.points.length) return OB.toast(OB.t('Select at least one insertion point'), 'warning');
    const btn = OB.$(root, '#fz-run');
    btn.disabled = true;
    try {
      const r = await OB.post('/api/fuzz/jobs', body);
      OB.toast(OB.t('Started {n} job(s)').replace('{n}', r.jobs.length), 'success');
      refreshJobs();
    } catch (e) { OB.fail(e); } finally { btn.disabled = false; }
  }

  function resultsTable(job) {
    const items = job.items || [];
    if (!items.length) return OB.empty(job.status === 'running' ? OB.t('Waiting for responses…') : (jobState[job.id] && jobState[job.id].all ? OB.t('No responses.') : OB.t('No matched responses — toggle "Show all" to see everything.')));
    const keys = Array.from(new Set(items.flatMap((r) => Object.keys(r.payload || {}))));
    return `<table class="table table-sm table-hover table-clickable"><thead><tr>${job.mode === 'sniper' && keys.length > 1 ? `<th>${OB.t('Point')}</th>` : ''}
      ${job.mode === 'sniper' && keys.length > 1 ? `<th>${OB.t('Payload')}</th>` : keys.map((k) => `<th>${OB.esc(k)}</th>`).join('')}
      <th>${OB.t('Status')}</th><th>${OB.t('Length')}</th><th>${OB.t('Words')}</th><th>${OB.t('Lines')}</th><th>ms</th><th>${OB.t('Signals')}</th></tr></thead><tbody>
      ${items.map((r) => {
        const pv = r.payload || {};
        const cells = job.mode === 'sniper' && keys.length > 1
          ? `<td class="mono small">${OB.esc(r.run)}</td><td class="mono ellip" style="max-width:220px">${OB.esc(pv[r.run])}</td>`
          : keys.map((k) => `<td class="mono ellip" style="max-width:220px" title="${OB.esc(pv[k])}">${OB.esc(pv[k])}</td>`).join('');
        return `<tr data-idx="${r.idx}" class="${r.matched ? '' : 'opacity-50'}">${cells}<td>${OB.statusBadge(r.status)}</td><td class="mono">${r.length}</td>
          <td class="mono">${r.words}</td><td class="mono">${r.lines}</td><td class="mono">${r.durationMs}</td>
          <td title="${OB.esc(OB.tx(r.evidence || ''))}">${(r.signals || []).map((t) => `<span class="badge ${r.score >= 60 ? 'text-bg-danger' : r.score >= 25 ? 'text-bg-warning' : 'text-bg-secondary'}">${OB.esc(OB.tx(t))}</span>`).join(' ')} ${(r.tags || []).filter((t) => !(r.signals || []).includes(t)).map((t) => `<span class="badge ${t === 'cross-session' ? 'text-bg-danger' : 'text-bg-secondary'}">${OB.esc(OB.tx(t))}</span>`).join(' ')}</td></tr>`;
      }).join('')}</tbody></table>${job.truncated ? `<div class="small text-body-secondary p-2">${OB.t('Showing the first {a} of {b}; narrow the search to see the rest.').replace('{a}', items.length).replace('{b}', job.eligible)}</div>` : ''}`;
  }

  function jobCard(job) {
    const st = jobState[job.id];
    const pct = job.total ? Math.min(100, Math.round((job.sent / job.total) * 100)) : 0;
    const el = OB.el(`<div class="card job-card ${st.collapsed ? 'collapsed' : ''}" data-job="${job.id}">
      <div class="card-header d-flex align-items-center gap-2 flex-wrap">
        <span class="job-caret">▾</span>
        ${OB.methodBadge(job.method)} <span class="mono ellipsis" style="max-width:42%" title="${OB.esc(job.host + job.path)}">${OB.esc(job.host)}<span class="text-body-secondary">${OB.esc(job.path)}</span></span>
        <span class="badge text-bg-dark">${OB.esc(OB.t(job.mode))}</span> ${OB.jobBadge(job.status)}
        ${job.engine === 'native' ? `<span class="badge text-bg-dark">${OB.t('built-in engine')}</span>` : ''}
        <span class="ms-auto d-flex align-items-center gap-2"><span class="small text-body-secondary">${OB.t('sent')} <b>${OB.fmt(job.sent)}</b>/${OB.fmt(job.total)} · ${OB.t('matched')} <b class="text-success">${OB.fmt(job.matched)}</b> · ${OB.dur(job.startedAt, job.finishedAt)}</span>
        ${job.status === 'running' || job.status === 'queued' ? `<button class="btn btn-sm btn-outline-danger" data-a="cancel">${OB.t('Cancel')}</button>` : OB.deleteButton(job.id)}</span>
      </div>
      <div class="card-body p-2">
        ${job.status === 'running' ? `<div class="progress mb-2"><div class="progress-bar bg-warning" style="width:${pct}%"></div></div>` : ''}
        ${job.error ? `<div class="alert alert-danger py-2 small mb-2">${OB.esc(OB.tx(job.error))}</div>` : ''}
        ${(job.warnings || []).map((w) => `<div class="alert alert-warning py-1 px-2 small mb-2">${OB.esc(OB.tx(w))}</div>`).join('')}
        <div class="d-flex align-items-center gap-2 mb-2 flex-wrap">
          <div>${Object.entries(job.statusCounts || {}).map(([k, v]) => `<span class="chip">${k} × ${v}</span>`).join('')}</div>
          <span class="small text-body-secondary">${OB.t('points')}: ${OB.esc((job.points || []).join(', '))} · ${OB.t('{n} payloads').replace('{n}', OB.fmt(job.payloadCount))}</span>
          <div class="ms-auto d-flex gap-2 align-items-center">
            <input class="form-control form-control-sm" style="width:170px" placeholder="${OB.t('Search results')}" data-a="q" value="${OB.esc(st.q)}">
            <div class="form-check form-switch m-0"><input class="form-check-input" type="checkbox" data-a="all" ${st.all ? 'checked' : ''}><label class="small">${OB.t('Show all')}</label></div>
            <button class="btn btn-sm btn-outline-secondary" data-a="cmd">${OB.t('Command')}</button>
          </div>
        </div>
        <div class="results-wrap" data-a="results">${OB.empty(OB.t('Loading…'))}</div>
      </div></div>`);
    el.querySelector('.card-header').addEventListener('click', (ev) => {
      if (ev.target.closest('button, input, a, select, label')) return;
      st.collapsed = !st.collapsed;
      el.classList.toggle('collapsed', st.collapsed);
      if (!st.collapsed) loadResults(el, job.id);
    });
    el.addEventListener('click', async (ev) => {
      const a = ev.target.closest('[data-a]');
      const tr = ev.target.closest('tr[data-idx]');
      if (tr) return showResult(job.id, tr.dataset.idx);
      if (ev.target.closest('[data-delete]')) { if (await OB.deleteResult('/api/fuzz/jobs/' + job.id)) refreshJobs(); return; }
      if (!a) return;
      if (a.dataset.a === 'cancel') { try { await OB.post(`/api/fuzz/jobs/${job.id}/cancel`); refreshJobs(); } catch (e) { OB.fail(e); } }
      if (a.dataset.a === 'cmd') {
        const full = await OB.api(`/api/fuzz/jobs/${job.id}?limit=1`);
        OB.modal(OB.t('ffuf command'), `<div class="form-label">${OB.t('Commands')}</div>${OB.raw((full.commands || []).join('\n\n'))}
          <div class="form-label mt-2">${OB.t('Template')} (${OB.esc(full.sessionTag || '')})</div>${OB.raw(full.templatePreview)}
          ${(full.stderrTail || []).length ? `<div class="form-label mt-2">${OB.t('ffuf output')}</div>${OB.raw(full.stderrTail.join('\n'))}` : ''}`);
      }
    });
    el.querySelector('[data-a="all"]').addEventListener('change', (ev) => { st.all = ev.target.checked; loadResults(el, job.id); });
    let deb;
    el.querySelector('[data-a="q"]').addEventListener('input', (ev) => { st.q = ev.target.value; clearTimeout(deb); deb = setTimeout(() => loadResults(el, job.id), 250); });
    return el;
  }

  async function loadResults(el, id) {
    const st = jobState[id];
    try {
      const j = await OB.api(`/api/fuzz/jobs/${id}?limit=500${st.all ? '&all=1' : ''}${st.q ? '&q=' + encodeURIComponent(st.q) : ''}`);
      const wrap = el.querySelector('[data-a="results"]');
      const top = wrap.scrollTop;
      wrap.innerHTML = resultsTable(j);
      wrap.scrollTop = top;
    } catch (e) { /* job evicted */ }
  }

  async function showResult(jobId, idx) {
    try {
      const r = await OB.api(`/api/fuzz/jobs/${jobId}/results/${idx}`);
      OB.modal(`${OB.t('Result')} #${idx} · ${r.status} · ${Object.values(r.payload || {}).join(' / ')}`,
        `${r.evidence ? `<div class="alert alert-warning py-2 small mb-2"><b>${OB.esc((r.signals || []).map(OB.tx).join(', '))}</b> — ${OB.esc(OB.tx(r.evidence))}</div>` : ''}${(r.tags || []).length ? `<div class="mb-2">${r.tags.map((t) => `<span class="badge text-bg-danger">${OB.esc(OB.tx(t))}</span>`).join(' ')}</div>` : ''}${OB.reqResp(r.request, r.response)}`);
    } catch (e) { OB.fail(e); }
  }

  const sigs = {};
  // cards are added between requests, so two runs at a time would add them twice
  const refreshJobs = OB.single(async () => {
    if (!root) return;
    const jobs = await history.load();
    if (!root) return;
    const box = OB.$(root, '#fz-jobs');
    if (!jobs.length) { box.innerHTML = OB.empty(OB.t('No fuzzing jobs yet. Configure the left side and press Run Exploit.')); return; }
    if (box.querySelector(':scope > .empty')) box.innerHTML = '';
    const present = new Set(jobs.map((j) => j.id));
    OB.$$(box, '[data-job]').forEach((c) => { if (!present.has(c.dataset.job)) c.remove(); });
    let prev = null;
    for (const j of jobs) {
      const st = jobState[j.id] = jobState[j.id] || { all: false, q: '', collapsed: j !== jobs[0] && !!j.finishedAt && j.finishedAt < opened };
      if (j.id === history.focus) st.collapsed = false;
      const sig = [j.status, j.sent, j.matched, j.results, (j.warnings || []).length, j.error].join('|');
      let card = box.querySelector(`[data-job="${j.id}"]`);
      if (!card || sigs[j.id] !== sig) {
        const fresh = jobCard(j);
        if (card) {
          const wrap = card.querySelector('[data-a="results"]');
          fresh.querySelector('[data-a="results"]').innerHTML = wrap.innerHTML;
          card.replaceWith(fresh);
        } else if (prev) prev.after(fresh); else box.prepend(fresh);
        card = fresh;
        sigs[j.id] = sig;
        if (!st.collapsed) loadResults(card, j.id);
      }
      prev = card;
    }
    history.done(box, refreshJobs);
  });

  OB.register('fuzzer', {
    title: 'Fuzzer',
    async mount(el, state) {
      root = el;
      pointsByEndpoint = {};
      chosenPoints = new Set();
      allCollapsed = false;
      history = OB.history('/api/fuzz/jobs', state.result, 'data-job');
      Object.keys(sigs).forEach((k) => delete sigs[k]);
      el.innerHTML = `
        <div class="ob-page-head"><div><h1>${OB.t('Fuzzer')}</h1><div class="sub">${OB.t('Parameter / IDOR fuzzing with ffuf, routed through Burp. Jobs run in parallel.')}</div></div>
          <div class="small text-body-secondary" id="fz-proxy"></div></div>
        <div class="row g-3">
          <div class="col-xxl-5 col-xl-6">
            <div class="card mb-3"><div class="card-header"><span class="step">1</span>${OB.t('Targets')}</div><div class="card-body" id="fz-picker"></div></div>
            <div class="card mb-3"><div class="card-header"><span class="step">2</span>${OB.t('Insertion points')}</div><div class="card-body">
              <div id="fz-points"></div>
              <div class="form-label mt-2">${OB.t('Template preview')} <span class="fw-normal">${OB.t('(first selected target)')}</span></div>
              <pre class="raw" id="fz-preview" style="max-height:200px"></pre></div></div>
            <div class="card mb-3"><div class="card-header"><span class="step">3</span>${OB.t('Payloads')}</div><div class="card-body">
              <div class="btn-group btn-group-sm mb-2" role="group">
                <input type="radio" class="btn-check" name="fz-ptype" id="fz-t1" value="DICTIONARY" checked><label class="btn btn-outline-secondary" for="fz-t1">${OB.t('Dictionary')}</label>
                <input type="radio" class="btn-check" name="fz-ptype" id="fz-t2" value="BRUTE"><label class="btn btn-outline-secondary" for="fz-t2">${OB.t('Brute force')}</label>
                <input type="radio" class="btn-check" name="fz-ptype" id="fz-t3" value="EXPRESSION"><label class="btn btn-outline-secondary" for="fz-t3">${OB.t('Expression')}</label>
                <input type="radio" class="btn-check" name="fz-ptype" id="fz-t4" value="SMART"><label class="btn btn-outline-secondary" for="fz-t4">${OB.t('Smart')}</label>
              </div>
              <div id="fz-p-DICTIONARY"><div class="form-label">${OB.t('Built-in wordlists')}</div><div id="fz-wls" class="mb-2"></div>
                <div class="form-label">${OB.t('Custom values (one per line)')}</div><textarea class="form-control mono" rows="3" id="fz-custom" placeholder="1001&#10;1002&#10;admin"></textarea></div>
              <div id="fz-p-BRUTE" hidden><div class="row g-2"><div class="col-6"><div class="form-label">${OB.t('Charset')}</div><input class="form-control mono" id="fz-charset" value="0123456789"></div>
                <div class="col-3"><div class="form-label">${OB.t('Min length')}</div><input type="number" class="form-control" id="fz-min" value="1" min="1"></div>
                <div class="col-3"><div class="form-label">${OB.t('Max length')}</div><input type="number" class="form-control" id="fz-max" value="3" min="1"></div></div></div>
              <div id="fz-p-EXPRESSION" hidden><div class="form-label">${OB.t('Expressions (one per line)')}</div>
                <textarea class="form-control mono" rows="3" id="fz-expr">range(1000,1050)
format("user%03d", range(1,20))
list(admin,root,"a,b")</textarea>
                <div class="small text-body-secondary mt-1">${OB.t('range(a,b[,step]) · list(…) · format("fmt", expr) · wordlist(ids)')}</div></div>
              <div id="fz-p-SMART" hidden><div class="small text-body-secondary mb-2">${OB.t('Payloads are chosen per insertion point from its name, value and type, encoded for their position, and every response is compared with the original one. Tick sets to override the choice.')}</div>
                <div id="fz-sets"></div></div>
              <div class="d-flex align-items-center gap-2 mt-2"><button class="btn btn-sm btn-outline-secondary text-nowrap" id="fz-pprev">${OB.t('Preview payloads')}</button><div id="fz-pcount" class="ellipsis"></div></div>
            </div></div>
            <div class="card mb-3"><div class="card-header"><span class="step">4</span>${OB.t('Attack mode & match rules')}</div><div class="card-body">
              <div class="row g-2 mb-2">
                <div class="col-6"><div class="form-label">${OB.t('Attack mode')}</div><select class="form-select" id="fz-mode">
                  <option value="sniper">${OB.t('Sniper (one point at a time)')}</option><option value="clusterbomb">${OB.t('Cluster bomb (all combinations)')}</option><option value="pitchfork">${OB.t('Pitchfork (same index)')}</option></select>
                  <div class="small text-body-secondary mt-1" id="fz-mode-note"></div></div>
                <div class="col-3"><div class="form-label">${OB.t('Threads')}</div><input type="number" class="form-control" id="fz-threads" placeholder="${OB.t('default')}"></div>
                <div class="col-3"><div class="form-label">${OB.t('Rate/s')}</div><input type="number" class="form-control" id="fz-rate" placeholder="${OB.t('default')}"></div>
              </div>
              <div class="row g-2">
                <div class="col-4"><div class="form-label">${OB.t('Match status')}</div><input class="form-control mono" id="fz-mc" placeholder="200-299,301,302,307,401,403,405,500"></div>
                <div class="col-4"><div class="form-label">${OB.t('Match size')}</div><input class="form-control mono" id="fz-ms" placeholder="${OB.t('e.g. 100-2000')}"></div>
                <div class="col-4"><div class="form-label">${OB.t('Match regex')}</div><input class="form-control mono" id="fz-mr" placeholder="${OB.t('e.g. &quot;email&quot;')}"></div>
                <div class="col-4"><div class="form-label">${OB.t('Filter status')}</div><input class="form-control mono" id="fz-fc" placeholder="${OB.t('e.g. 404')}"></div>
                <div class="col-4"><div class="form-label">${OB.t('Filter size')}</div><input class="form-control mono" id="fz-fs" placeholder="${OB.t('e.g. 0')}"></div>
                <div class="col-4"><div class="form-label">${OB.t('Filter regex')}</div><input class="form-control mono" id="fz-fr" placeholder="${OB.t('e.g. not found')}"></div>
              </div>
              <div class="form-check form-switch mt-2"><input class="form-check-input" type="checkbox" id="fz-ac"><label class="form-check-label small" for="fz-ac">${OB.t('ffuf auto-calibration (-ac)')}</label></div>
              <div class="small text-body-secondary mt-1">${OB.t('Filters are passed to ffuf (-fc/-fs/-fr). Matchers decide which responses count as valid; others stay available via Show all.')}</div>
            </div></div>
          </div>
          <div class="col-xxl-7 col-xl-6">
            <div class="card jobs-panel">
              <div class="card-header"><h2>${OB.t('Jobs')}</h2>
                <div class="ms-auto d-flex gap-2">
                  <button class="btn btn-sm btn-outline-secondary" id="fz-collapse">${OB.t('Collapse all')}</button>
                  <button class="btn btn-sm btn-outline-secondary" id="fz-clear">${OB.t('Clear finished')}</button>
                </div></div>
              <div class="jobs-panel-body" id="fz-jobs"></div>
            </div>
          </div>
        </div>
        <button class="btn btn-accent fab" id="fz-run">▶ ${OB.t('Run Exploit')}</button>`;
      picker = OB.picker(OB.$(el, '#fz-picker'), {
        preselect: state.ids || [],
        badges: (e) => (e.flags || []).filter((f) => f === 'idor-candidate' || f === 'external').map(OB.flagBadge).join(''),
        onChange: (ids) => loadPoints(ids),
      });
      OB.$$(el, 'input[name="fz-ptype"]').forEach((r) => r.addEventListener('change', syncPayloadType));
      OB.$(el, '#fz-points').addEventListener('change', (ev) => {
        const row = ev.target.closest('[data-key]');
        if (!row) return;
        if (ev.target.checked) chosenPoints.add(row.dataset.key); else chosenPoints.delete(row.dataset.key);
        renderPreview();
      });
      OB.$(el, '#fz-pprev').addEventListener('click', previewPayloads);
      OB.$(el, '#fz-run').addEventListener('click', run);
      OB.$(el, '#fz-clear').addEventListener('click', async () => { if (await OB.deleteFinished('/api/fuzz/jobs/clear')) refreshJobs(); });
      OB.$(el, '#fz-collapse').addEventListener('click', () => {
        allCollapsed = !allCollapsed;
        OB.$$(root, '#fz-jobs .job-card').forEach((c) => {
          (jobState[c.dataset.job] = jobState[c.dataset.job] || { all: false, q: '', collapsed: false }).collapsed = allCollapsed;
          c.classList.toggle('collapsed', allCollapsed);
          if (!allCollapsed) loadResults(c, c.dataset.job);
        });
        OB.$(root, '#fz-collapse').textContent = allCollapsed ? OB.t('Expand all') : OB.t('Collapse all');
      });
      try {
        const [eps, wls, settings] = await Promise.all([OB.api('/api/endpoints'), OB.api('/api/fuzz/wordlists'), OB.api('/api/settings')]);
        const sets = await OB.api('/api/fuzz/smart/sets');
        OB.$(el, '#fz-sets').innerHTML = sets.map((s) => `<div class="form-check"><input class="form-check-input fz-set" type="checkbox" value="${OB.esc(s.id)}" id="fz-s-${OB.esc(s.id)}">
          <label class="form-check-label small" for="fz-s-${OB.esc(s.id)}"><span class="fw-semibold">${OB.esc(s.id)}</span> <span class="text-body-secondary">${OB.esc(OB.t(s.description))}</span></label></div>`).join('');
        picker.setItems(eps.items);
        OB.$(el, '#fz-wls').innerHTML = wls.map((w, i) => `<div class="form-check">
          <input class="form-check-input fz-wl" type="checkbox" value="${OB.esc(w.name)}" id="fz-wl${i}" ${i === 0 ? 'checked' : ''}>
          <label class="form-check-label small" for="fz-wl${i}"><span class="fw-semibold">${OB.esc(w.name)}</span> <span class="text-body-secondary">(${w.size}) ${OB.esc(OB.t(w.description))}</span></label></div>`).join('');
        OB.$(el, '#fz-proxy').innerHTML = settings.proxyEnabled
          ? `${OB.t('Routing via Burp')} <span class="mono">${OB.esc(settings.proxyHost)}:${settings.proxyPort}</span> · <a href="#/settings">${OB.t('Settings')}</a>`
          : `<span class="text-warning">${OB.t('Proxy routing disabled')}</span> · <a href="#/settings">${OB.t('Settings')}</a>`;
        if (state.ids && state.ids.length) loadPoints(state.ids); else renderPoints([]);
      } catch (e) { OB.fail(e); }
      poll = OB.poller(refreshJobs, 1500);
    },
    async onData() {
      if (!root) return;
      try { picker.setItems((await OB.api('/api/endpoints')).items); } catch (e) { /* ignore */ }
    },
    unmount() { if (poll) poll.stop(); root = null; },
  });
})();
