/* Endpoints: collected operations with search, saved filters, and a synced detail panel. */
(function () {
  'use strict';
  const OB = window.OB;
  let root = null, items = [], selectedId = null, detailCache = null;
  const hidden = new Set(OB.hiddenKinds);

  function filters() {
    return {
      q: OB.$(root, '#ep-q').value.trim().toLowerCase(),
      host: OB.$(root, '#ep-host').value,
      flag: OB.$(root, '#ep-flag').value,
      ext: OB.$(root, '#ep-ext').checked,
    };
  }

  function applyFilter(f) {
    OB.$(root, '#ep-q').value = f.q || '';
    OB.$(root, '#ep-host').value = f.host || '';
    OB.$(root, '#ep-flag').value = f.flag || '';
    OB.$(root, '#ep-ext').checked = !!f.ext;
    renderTable();
  }

  function visible() {
    const f = filters();
    return items.filter((e) => (!f.host || e.host === f.host) && (!f.flag || (e.flags || []).includes(f.flag)) && (!f.ext || e.external)
      && !hidden.has(e.kind) && (!f.q || (e.method + ' ' + e.host + e.path + ' ' + (e.operation || '')).toLowerCase().includes(f.q)));
  }

  function authCell(e) {
    if (e.authTypes && e.authTypes.length) return e.authTypes.map((t) => `<span class="badge text-bg-success">${OB.esc(t)}</span>`).join(' ');
    return `<span class="badge text-bg-secondary">${OB.t('none')}</span>`;
  }

  function renderSelectors() {
    const hosts = Array.from(new Set(items.map((e) => e.host))).sort();
    const flags = Array.from(new Set(items.flatMap((e) => e.flags || []))).sort();
    const hs = OB.$(root, '#ep-host'), fs = OB.$(root, '#ep-flag');
    const ch = hs.value, cf = fs.value;
    hs.innerHTML = `<option value="">${OB.t('All hosts')}</option>` + hosts.map((h) => `<option>${OB.esc(h)}</option>`).join('');
    fs.innerHTML = `<option value="">${OB.t('All flags')}</option>` + flags.map((f) => `<option>${OB.esc(f)}</option>`).join('');
    hs.value = hosts.includes(ch) ? ch : '';
    fs.value = flags.includes(cf) ? cf : '';
    const saved = OB.store.get('filters', []);
    OB.$(root, '#ep-saved').innerHTML = `<option value="">${OB.t('Saved filters…')}</option>` + saved.map((s, i) => `<option value="${i}">${OB.esc(s.name)}</option>`).join('');
  }

  function renderTable() {
    OB.kindChips(OB.$(root, '#ep-kinds'), items, hidden, renderTable);
    const vis = visible();
    OB.$(root, '#ep-count').textContent = OB.t('{a} of {b}').replace('{a}', vis.length).replace('{b}', items.length);
    const body = OB.$(root, '#ep-body');
    if (!vis.length) {
      body.innerHTML = `<tr><td colspan="6">${OB.empty(items.length ? OB.t('No endpoint matches the filter.') : OB.t("No endpoints collected yet. Browse the target with Burp's proxy enabled."))}</td></tr>`;
      return;
    }
    body.innerHTML = vis.map((e) => `<tr data-id="${e.id}" class="${e.id === selectedId ? 'selected' : ''}">
      <td>${OB.methodBadge(e.method)}</td>
      <td class="ellip" style="width:20%" title="${OB.esc(e.host)}">${OB.esc(e.host)}</td>
      <td class="ellip mono" style="width:38%" title="${OB.pathTitle(e)}">${OB.pathLabel(e)}</td>
      <td class="text-nowrap">${authCell(e)}</td>
      <td class="mono">${e.hits}</td>
      <td>${(e.flags || []).map(OB.flagBadge).join('')}</td></tr>`).join('');
  }

  async function showDetail(id, scroll) {
    selectedId = id;
    OB.$$(root, '#ep-body tr').forEach((tr) => tr.classList.toggle('selected', tr.dataset.id === id));
    const panel = OB.$(root, '#ep-detail');
    panel.innerHTML = OB.empty('Loading…');
    let e;
    try { e = await OB.api('/api/endpoints/' + encodeURIComponent(id)); } catch (err) { panel.innerHTML = `<div class="alert alert-danger">${OB.esc(err.message)}</div>`; return; }
    detailCache = e;
    const params = Object.values(e.params || {});
    const samples = (e.samples || []).slice().reverse();
    panel.innerHTML = `
      <div class="card"><div class="card-header d-flex justify-content-between align-items-center">
        <span>${OB.methodBadge(e.method)} <span class="mono">${OB.pathLabel(e)}</span></span>
        <button class="btn-close btn-sm" id="ep-close" title="Close"></button></div>
      <div class="card-body">
        <dl class="kv mb-2"><dt>${OB.t('Origin')}</dt><dd class="mono">${OB.esc(e.origin)}</dd>
          <dt>${OB.t('Kind')}</dt><dd>${OB.t(e.kind)}</dd>
          <dt>${OB.t('Hits')}</dt><dd>${e.hits} · ${OB.t('auth')} ${e.authHits} · ${OB.t('anon')} ${e.anonHits}</dd>
          <dt>${OB.t('Sessions')}</dt><dd class="mono">${(e.sessionTags || []).map(OB.esc).join(', ') || '–'}</dd>
          <dt>${OB.t('Last seen')}</dt><dd>${OB.ago(e.lastSeen)}</dd>
          <dt>${OB.t('Flags')}</dt><dd>${(e.flags || []).map(OB.flagBadge).join('') || '–'}</dd></dl>
        <div class="d-flex gap-2 mb-3 flex-wrap">
          <button class="btn btn-sm btn-accent" data-act="scanner">${OB.t('Scan')}</button>
          <button class="btn btn-sm btn-outline-secondary" data-act="fuzzer">${OB.t('Fuzz')}</button>
          <button class="btn btn-sm btn-outline-secondary" data-act="ai">${OB.t('AI test')}</button>
          <button class="btn btn-sm btn-outline-secondary" data-act="audit" title="${OB.t('Audit the code of this API')}">${OB.t('Audit code')}</button>
          ${(e.flags || []).includes('jwt') ? '<button class="btn btn-sm btn-outline-secondary" data-act="jwt">JWT</button>' : ''}
          <button class="btn btn-sm btn-outline-secondary" data-act="flow">${OB.t('Flow')}</button>
          <a class="btn btn-sm btn-outline-secondary" target="_blank" href="${OB.withToken('/api/openapi.yaml?download=1&ids=' + e.id)}">OpenAPI</a></div>
        <ul class="nav nav-tabs" role="tablist">
          <li class="nav-item"><button class="nav-link active" data-bs-toggle="tab" data-bs-target="#ept-params" type="button">${OB.t('Params')} (${params.length})</button></li>
          <li class="nav-item"><button class="nav-link" data-bs-toggle="tab" data-bs-target="#ept-samples" type="button">${OB.t('Request / Response')}</button></li>
          <li class="nav-item"><button class="nav-link" data-bs-toggle="tab" data-bs-target="#ept-schema" type="button">${OB.t('Schemas')}</button></li>
          <li class="nav-item"><button class="nav-link" data-bs-toggle="tab" data-bs-target="#ept-decoded" type="button" id="ep-dec-tab">${OB.t('Decoded')}</button></li>
          <li class="nav-item"><button class="nav-link" data-bs-toggle="tab" data-bs-target="#ept-advice" type="button" id="ep-adv-tab">${OB.t('Recommended tests')}</button></li>
          ${(e.messages || []).length ? `<li class="nav-item"><button class="nav-link" data-bs-toggle="tab" data-bs-target="#ept-messages" type="button">${OB.t('Messages')} (${e.messages.length})</button></li>` : ''}
        </ul>
        <div class="tab-content pt-2">
          <div class="tab-pane fade show active" id="ept-params">
            ${params.length ? `<table class="table table-sm"><thead><tr><th>${OB.t('In')}</th><th>${OB.t('Name')}</th><th>${OB.t('Type')}</th><th>${OB.t('Examples')}</th></tr></thead><tbody>
              ${params.map((p) => `<tr><td><span class="badge text-bg-secondary">${p.location.toLowerCase()}</span></td><td class="mono ellip" style="width:30%" title="${OB.esc(p.name)}">${OB.esc(p.name)}</td>
              <td class="mono">${OB.esc(p.type)}${p.format ? ' <span class="text-body-secondary">(' + OB.esc(p.format) + ')</span>' : ''}</td>
              <td class="mono ellip" style="width:40%" title="${OB.esc((p.examples || []).join(', '))}">${OB.esc((p.examples || []).join(', '))}</td></tr>`).join('')}</tbody></table>` : OB.empty(OB.t('No parameters'))}
          </div>
          <div class="tab-pane fade" id="ept-samples">
            ${samples.length ? `<select class="form-select form-select-sm mb-2" id="ep-sample">${samples.map((s, i) => `<option value="${i}">${OB.esc(new Date(s.ts).toLocaleTimeString())} · ${s.status} · ${OB.esc(s.sessionTag)} · ${OB.esc(s.url)}</option>`).join('')}</select>
              <div id="ep-sample-body"></div>` : OB.empty(OB.t('No samples'))}
          </div>
          <div class="tab-pane fade" id="ept-schema">
            <div class="form-label">${OB.t('Request body')} ${OB.esc(e.requestContentType || '')}</div>${OB.raw(e.requestSchema ? JSON.stringify(e.requestSchema, null, 2) : '(none)')}
            ${Object.entries(e.responses || {}).map(([st, r]) => `<div class="form-label mt-2">${OB.t('Response')} ${OB.statusBadge(st)} ${OB.esc(r.contentType || '')} · ${r.count}x</div>${OB.raw(r.schema ? JSON.stringify(r.schema, null, 2) : '(no JSON schema)')}`).join('')}
          </div>
          <div class="tab-pane fade" id="ept-decoded">${OB.empty('Loading…')}</div>
          <div class="tab-pane fade" id="ept-advice"></div>
          <div class="tab-pane fade" id="ept-messages">${(e.messages || []).slice().reverse().map((m) => `<div class="ws-msg"><div class="small text-body-secondary">
            ${m.client ? '↑ ' + OB.t('client') : '↓ ' + OB.t('server')} · ${OB.esc(new Date(m.ts).toLocaleTimeString())}${m.binary ? ' · ' + OB.t('binary (hex)') : ''}</div>${OB.raw(m.payload)}</div>`).join('')}</div>
        </div></div></div>`;
    const showSample = () => {
      const s = samples[Number(OB.$(panel, '#ep-sample').value)];
      OB.$(panel, '#ep-sample-body').innerHTML = `<div class="form-label">Request</div>${OB.raw(s.request)}<div class="form-label mt-2">Response</div>${OB.raw(s.response)}`;
    };
    if (samples.length) { OB.$(panel, '#ep-sample').addEventListener('change', showSample); showSample(); }
    loadDecoded(panel, e.id);
    loadAdvice(panel, e);
    OB.$(panel, '#ep-close').addEventListener('click', () => { selectedId = null; panel.innerHTML = placeholder(); renderTable(); });
    panel.firstElementChild.addEventListener('click', (ev) => {
      const act = ev.target.closest('[data-act]');
      if (!act) return;
      const view = act.dataset.act;
      if (view === 'flow') OB.go('flow', { endpointId: e.id, host: e.host });
      else if (view === 'jwt') OB.go('jwt', { endpointId: e.id });
      else if (view === 'audit') OB.go('ai', { mode: 'audit', scope: { endpointIds: [e.id] } });
      else OB.go(view, { ids: [e.id] });
    });
    if (scroll) {
      const row = OB.$(root, `#ep-body tr[data-id="${id}"]`);
      if (row) row.scrollIntoView({ block: 'nearest' });
    }
    panel.scrollTop = 0;
  }

  /** Tests the AI recommended for this endpoint, and where the code uses its route. */
  async function loadAdvice(panel, e) {
    const box = OB.$(panel, '#ept-advice');
    let list = [], code = [];
    try {
      list = await OB.api('/api/ai/suggestions?endpointId=' + encodeURIComponent(e.id));
      code = ((await OB.api('/api/code')).routes || []).filter((r) => r.endpointId === e.id);
    } catch (err) { box.innerHTML = OB.empty(OB.esc(err.message)); return; }
    if (selectedId !== e.id) return;
    OB.$(panel, '#ep-adv-tab').textContent = OB.t('Recommended tests') + ' (' + list.length + ')';
    box.innerHTML = `${list.length ? OB.suggestionsHtml(list) : OB.empty(OB.t('No recommendation yet. The AI can read the captured requests and suggest tactics and payloads without sending anything to the target.'))}
      <button class="btn btn-sm btn-outline-secondary mt-2" data-adv="1">${OB.t('Ask the AI for recommendations')}</button>
      ${code.length ? `<div class="form-label mt-3">${OB.t('Used in code')}</div>${code.flatMap((r) => r.at).slice(0, 12).map((h) => `<a href="#" class="d-block small mono ellipsis" data-code="${OB.esc(h.fileId)}:${h.line}:${h.column}">${OB.esc(h.file)}:${h.line}</a>`).join('')}` : ''}`;
    box.addEventListener('click', async (ev) => {
      const c = ev.target.closest('[data-code]');
      if (c) { ev.preventDefault(); const [id, line, column] = c.dataset.code.split(':'); OB.showCode(id, line, column); return; }
      if (ev.target.closest('[data-adv]')) { OB.go('ai', { mode: 'advise', ids: [e.id] }); return; }
      OB.suggestionClick(ev, (id) => list.find((s) => s.id === id));
    });
  }

  /** Smart-decoded parameter values (Base64 / URL / hex / JWT / serialized …). */
  async function loadDecoded(panel, id) {
    const box = OB.$(panel, '#ept-decoded');
    let list = [];
    try { list = await OB.api('/api/endpoints/' + encodeURIComponent(id) + '/decoded'); } catch (err) { box.innerHTML = OB.empty(OB.esc(err.message)); return; }
    if (selectedId !== id) return;
    OB.$(panel, '#ep-dec-tab').textContent = OB.t('Decoded') + ' (' + list.length + ')';
    if (!list.length) { box.innerHTML = OB.empty(OB.t('No encoded values found in parameters, cookies or auth headers.')); return; }
    box.innerHTML = list.map((d, i) => `<div class="mb-3">
        <div class="d-flex align-items-center gap-2 mb-1 flex-wrap"><span class="badge text-bg-secondary">${OB.esc(d.where)}</span>
          <span class="chip">${OB.esc(d.chain || 'detected')}</span>
          ${d.serialized ? `<span class="badge text-bg-danger">${OB.esc(d.serialized)}</span>` : ''}
          ${(d.hints || []).map((h) => `<span class="badge text-bg-info">${OB.esc(h)}</span>`).join('')}
          <button class="btn btn-sm btn-link ms-auto p-0" data-dec="${i}">${OB.t('Open in Decoder')}</button></div>
        <div class="small mono text-body-secondary ellipsis" title="${OB.esc(d.input)}">${OB.esc(d.input)}</div>
        ${OB.raw(d.output)}</div>`).join('');
    box.addEventListener('click', (ev) => {
      const b = ev.target.closest('[data-dec]');
      if (b) OB.go('decoder', { input: list[Number(b.dataset.dec)].input });
    });
  }

  const placeholder = () => `<div class="card"><div class="card-body">${OB.empty(OB.t('Select an endpoint to see parameters, schemas and captured requests.'))}</div></div>`;

  async function load() {
    const data = await OB.api('/api/endpoints');
    items = data.items || [];
    renderSelectors();
    renderTable();
    OB.$(root, '#ep-scope').textContent = OB.scopeHint(OB.stats);
  }

  OB.register('endpoints', {
    title: 'Endpoints',
    async mount(el, state) {
      root = el;
      selectedId = null;
      el.innerHTML = `
        <div class="ob-page-head"><div><h1>${OB.t('Endpoints')}</h1><div class="sub">${OB.t('Templated operations inferred from proxied traffic.')}</div></div>
          <div class="d-flex gap-2"><button class="btn btn-sm btn-outline-secondary" id="ep-import" title="${OB.t('Collects matching messages already in Burp → Proxy → HTTP / WebSockets history.')}">${OB.t('Import proxy history')}</button>
            <button class="btn btn-sm btn-outline-danger" id="ep-clear">${OB.t('Clear collected data')}</button></div></div>
        <div class="card mb-3"><div class="card-body py-2 d-flex gap-2 flex-wrap align-items-center">
          <input class="form-control form-control-sm" style="max-width:280px" placeholder="${OB.t('Search method, host or path')}" id="ep-q">
          <select class="form-select form-select-sm" style="width:auto;max-width:220px" id="ep-host"></select>
          <select class="form-select form-select-sm" style="width:auto" id="ep-flag"></select>
          <div class="form-check form-switch m-0"><input class="form-check-input" type="checkbox" id="ep-ext"><label class="form-check-label small" for="ep-ext">${OB.t('External only')}</label></div>
          <div class="vr mx-1"></div>
          <select class="form-select form-select-sm" style="width:auto;max-width:200px" id="ep-saved"></select>
          <button class="btn btn-sm btn-outline-secondary" id="ep-save">${OB.t('Save filter')}</button>
          <button class="btn btn-sm btn-outline-secondary" id="ep-del" title="${OB.t('Delete selected saved filter')}">${OB.t('Delete')}</button>
          <span class="ms-auto small text-body-secondary" id="ep-count"></span>
          <div class="kind-chips w-100" id="ep-kinds"></div>
          <div class="small text-body-secondary w-100" id="ep-scope"></div>
        </div></div>
        <div class="row g-3">
          <div class="col-xl-7"><div class="card"><div class="card-body p-0 scroll-y" style="max-height:calc(100vh - 210px)" id="ep-scroll">
            <table class="table table-sm table-hover table-clickable" style="table-layout:fixed"><thead><tr>
              <th style="width:70px">${OB.t('Method')}</th><th style="width:16%">${OB.t('Host')}</th><th>${OB.t('Path')}</th><th style="width:110px">${OB.t('Auth')}</th><th style="width:52px">${OB.t('Hits')}</th><th style="width:28%">${OB.t('Flags')}</th>
            </tr></thead><tbody id="ep-body"></tbody></table></div></div></div>
          <div class="col-xl-5"><div class="detail-panel" id="ep-detail">${placeholder()}</div></div>
        </div>`;
      ['#ep-q'].forEach((s) => OB.$(el, s).addEventListener('input', renderTable));
      ['#ep-host', '#ep-flag', '#ep-ext'].forEach((s) => OB.$(el, s).addEventListener('change', renderTable));
      OB.$(el, '#ep-body').addEventListener('click', (ev) => {
        const tr = ev.target.closest('tr[data-id]');
        if (tr) showDetail(tr.dataset.id, false);
      });
      OB.$(el, '#ep-save').addEventListener('click', () => {
        const name = prompt(OB.t('Name for this filter:'));
        if (!name) return;
        const saved = OB.store.get('filters', []);
        saved.push({ name, ...filters() });
        OB.store.set('filters', saved);
        renderSelectors();
        OB.toast(OB.t('Filter saved'), 'success');
      });
      OB.$(el, '#ep-saved').addEventListener('change', (ev) => {
        const f = OB.store.get('filters', [])[Number(ev.target.value)];
        if (f) applyFilter(f);
      });
      OB.$(el, '#ep-del').addEventListener('click', () => {
        const i = OB.$(el, '#ep-saved').value;
        if (i === '') return OB.toast(OB.t('Pick a saved filter first'), 'warning');
        const saved = OB.store.get('filters', []);
        saved.splice(Number(i), 1);
        OB.store.set('filters', saved);
        renderSelectors();
      });
      OB.$(el, '#ep-import').addEventListener('click', async () => {
        try { await OB.post('/api/collect/import'); OB.toast(OB.t('Importing the proxy history…'), 'info'); } catch (e) { OB.fail(e); }
      });
      OB.$(el, '#ep-clear').addEventListener('click', async () => {
        if (!confirm(OB.t('Delete all collected endpoints and call logs? This cannot be undone.'))) return;
        try { await OB.post('/api/collect/clear'); selectedId = null; OB.$(el, '#ep-detail').innerHTML = placeholder(); await load(); OB.toast(OB.t('Collected data cleared'), 'success'); } catch (e) { OB.fail(e); }
      });
      try {
        await load();
        if (state.flag || state.host) applyFilter({ flag: state.flag, host: state.host });
        if (state.id) showDetail(state.id, true);
      } catch (e) { OB.fail(e); }
    },
    async onData() {
      if (!root) return;
      const scroll = OB.$(root, '#ep-scroll');
      const top = scroll ? scroll.scrollTop : 0;
      await load();
      if (scroll) scroll.scrollTop = top;
    },
    unmount() { root = null; detailCache = null; },
  });
})();
