/* Assessment projects: one folder each, with everything that was collected and found. */
(function () {
  'use strict';
  const OB = window.OB;
  const SEVS = ['critical', 'high', 'medium', 'low', 'info'];
  const FOLDERS = {
    traffic: { label: 'Collected traffic', view: 'endpoints' },
    code: { label: 'Captured code', view: 'code' },
    audits: { label: 'AI code audits', view: 'code' },
    scans: { label: 'Scanner results', view: 'scanner' },
    fuzz: { label: 'Fuzzing results', view: 'fuzzer' },
    ai: { label: 'AI tests, audits and recommendations', view: 'ai' },
  };
  const MODE = { test: 'Test', audit: 'Code audit', advise: 'Recommendations' };
  let root = null, data = null, shown = null, detail = null, poll = null, sig = '';
  const open = new Set(['traffic', 'scans', 'ai']);

  const T = (s, v) => Object.entries(v || {}).reduce((a, [k, x]) => a.replace(`{${k}}`, x), OB.t(s));
  const size = (b) => (b < 1024 ? `${b} B` : b < 1048576 ? `${(b / 1024).toFixed(0)} KB` : b < 1073741824 ? `${(b / 1048576).toFixed(1)} MB` : `${(b / 1073741824).toFixed(1)} GB`);
  const pills = (sev) => SEVS.filter((s) => sev && sev[s]).map((s) => `<span class="sev-pill sev-${s}" title="${s}">${sev[s]}</span>`).join(' ');
  const current = () => data.items.find((p) => p.id === shown);

  // ------------------------------------------------------------------ list

  function card(p) {
    const s = p.stats || {}, sites = (s.sites || []).map((x) => x.name);
    const n = [['Endpoints', s.endpoints], ['Scans', s.scans], ['Fuzzing', s.fuzz], ['AI', s.ai], ['Vulnerabilities in code', s.issues]].filter(([, v]) => v);
    return `<button type="button" class="project-row ${p.id === shown ? 'on' : ''}" data-id="${OB.esc(p.id)}" aria-pressed="${p.id === shown}">
      <span class="d-flex align-items-center gap-2"><b class="ellipsis">${OB.esc(OB.projectName(p.name))}</b>${p.active ? `<span class="badge text-bg-success">${OB.t('In use')}</span>` : ''}
        <span class="ms-auto small text-body-secondary text-nowrap">${OB.ago(p.changed)}</span></span>
      <span class="mono small text-body-secondary ellipsis d-block">${sites.length ? OB.esc(sites.slice(0, 3).join(', ')) + (sites.length > 3 ? ` +${sites.length - 3}` : '') : OB.t('Nothing collected yet')}</span>
      ${n.length ? `<span class="d-block mt-1">${n.map(([k, v]) => `<span class="chip">${OB.t(k)} ${OB.fmt(v)}</span>`).join('')}</span>` : ''}</button>`;
  }

  // ------------------------------------------------------------------ folder tree

  function item(key, x) {
    const when = `<span class="when">${OB.ago(x.createdAt || x.ts)}</span>`;
    if (key === 'traffic') return `<span class="mono ellipsis">${OB.esc(x.name)}</span><span class="when">${T('{n} endpoints', { n: OB.fmt(x.endpoints) })}</span>`;
    if (key === 'audits') return `<span class="mono ellipsis">${OB.esc(x.site.startsWith('folder:') ? `${OB.t('Local source')} (${x.site.slice(7)})` : x.site)}</span>${pills(x.severities)}<span class="when">${T('{n} code units', { n: OB.fmt(x.units) })} · ${OB.ago(x.ts)}</span>`;
    if (key === 'scans') return `<span class="ellipsis">${OB.esc(OB.tx(x.label))}</span>${OB.jobBadge(x.status)}${pills(x.severities)}${when}`;
    if (key === 'fuzz') return `<span class="mono ellipsis">${OB.esc(x.label)}</span>${OB.jobBadge(x.status)}${x.interesting ? `<span class="badge text-bg-warning">${T('{n} to review', { n: OB.fmt(x.interesting) })}</span>` : ''}${when}`;
    return `<span class="ellipsis">${OB.t(MODE[x.mode] || x.mode)} · ${OB.esc(x.model)}</span>${OB.jobBadge(x.status)}${pills(x.severities)}${x.suggested ? `<span class="chip m-0">${T('{n} recommendations', { n: x.suggested })}</span>` : ''}${x.saved ? `<span class="chip m-0">${T('{n} in code', { n: x.saved })}</span>` : ''}${when}`;
  }

  function folder(p, f) {
    const def = FOLDERS[f.key], items = f.items || [], can = items.length > 0, on = can && open.has(f.key);
    return `<div class="project-folder"><button type="button" class="head" data-folder="${f.key}" ${can ? `aria-expanded="${on}"` : 'disabled'}>
        <span class="caret">${can ? (on ? '▾' : '▸') : ''}</span><span class="mono">${f.key}/</span><span class="text-body-secondary ellipsis">${OB.t(def.label)}</span>
        <span class="ms-auto text-nowrap">${f.count ? `<b>${T('{n} items', { n: OB.fmt(f.count) })}</b> <span class="text-body-secondary small">· ${size(f.bytes)}</span>` : `<span class="text-body-secondary small">${OB.t('empty')}</span>`}</span></button>
      ${on ? `<div class="items">${items.map((x) => (p.active ? `<button type="button" class="project-item" data-open="${f.key}" data-item="${OB.esc(x.id || x.name || '')}">${item(f.key, x)}</button>` : `<div class="project-item">${item(f.key, x)}</div>`)).join('')}
        ${f.count > items.length && f.key !== 'traffic' ? `<div class="small text-body-secondary px-2 py-1">${T('and {n} more', { n: OB.fmt(f.count - items.length) })}</div>` : ''}</div>` : ''}</div>`;
  }

  function renderDetail() {
    const p = current(), box = OB.$(root, '#pj-detail');
    if (!p) { box.innerHTML = ''; return; }
    const d = detail && detail.id === p.id ? detail : null, n = p.stats && p.stats.sessions;
    box.innerHTML = `<div class="card"><div class="card-header d-flex align-items-center gap-2 flex-wrap"><h2 class="project-title ellipsis">${OB.esc(OB.projectName(p.name))}</h2>
        <div class="ms-auto d-flex gap-2 flex-wrap">${p.active ? '' : `<button class="btn btn-sm btn-accent" data-do="open">${OB.t('Switch to this project')}</button>`}
          ${data.saved ? `<button class="btn btn-sm btn-outline-secondary" data-do="edit">${OB.t('Edit')}</button><button class="btn btn-sm btn-outline-danger" data-do="delete">${OB.t('Delete')}</button>` : ''}</div></div>
      <div class="card-body">
        ${p.note ? `<div class="mb-2" style="white-space:pre-wrap">${OB.esc(p.note)}</div>` : ''}
        ${p.path ? `<div class="d-flex align-items-center gap-2 mb-3 flex-wrap"><span class="mono small text-break">${OB.esc(p.path)}</span>
          <span class="d-flex gap-2"><button class="btn btn-sm btn-outline-secondary" data-do="reveal">${OB.t('Open folder')}</button><button class="btn btn-sm btn-outline-secondary" data-do="copy">${OB.t('Copy path')}</button></span></div>` : ''}
        ${d ? d.folders.map((f) => folder(p, f)).join('') : OB.empty(OB.t('Loading…'))}
        ${n ? `<div class="project-folder"><div class="head"><span class="caret"></span><span class="mono">sessions.json</span><span class="text-body-secondary ellipsis">${OB.t('Accounts for access control tests')}</span><b class="ms-auto">${n}</b></div></div>` : ''}
        <div class="small text-body-secondary mt-3">${d && d.bytes ? T('{size} in total. ', { size: size(d.bytes) }) : ''}${p.active ? OB.t('Click a result to open it.') : OB.t('Switch to this project to open its results.')}</div>
      </div></div>`;
  }

  function render() {
    OB.$(root, '#pj-list').innerHTML = data.items.map(card).join('');
    OB.$(root, '#pj-new').disabled = !data.saved;
    OB.$(root, '#pj-memory').hidden = data.saved;
    renderDetail();
  }

  async function loadDetail() {
    const id = shown, d = await OB.api('/api/projects/' + encodeURIComponent(id));
    if (!root || id !== shown) return;
    detail = d;
    renderDetail();
  }

  async function refresh() {
    const l = await OB.api('/api/projects');
    if (!root) return;
    const now = JSON.stringify(l);
    if (now === sig) return;
    sig = now;
    data = l;
    if (!current()) shown = l.active;
    render();
    await loadDetail();
  }

  // ------------------------------------------------------------------ actions

  function editor(p) {
    const body = OB.modal(OB.t(p ? 'Edit project' : 'New project'), `<form>
      <label class="form-label" for="pj-name">${OB.t('Name')}</label><input class="form-control" id="pj-name" maxlength="80" required value="${OB.esc(p ? p.name : '')}" placeholder="${OB.t('For example the customer and the year')}">
      <label class="form-label mt-3" for="pj-note">${OB.t('Note')}</label><textarea class="form-control" id="pj-note" rows="3" maxlength="2000" placeholder="${OB.t('Period, scope, contact …')}">${OB.esc(p ? p.note : '')}</textarea>
      <div class="small text-body-secondary mt-2">${p ? OB.t('The folder is renamed with the project.') : OB.t('The new project starts empty and becomes the one in use: traffic and results go there from now on. The other projects stay as they are.')}</div>
      <button class="btn btn-accent mt-3">${OB.t(p ? 'Save' : 'Create')}</button></form>`);
    const name = body.querySelector('#pj-name');
    document.getElementById('ob-modal').addEventListener('shown.bs.modal', () => name.focus(), { once: true });
    body.querySelector('form').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const b = { name: name.value, note: body.querySelector('#pj-note').value };
      try {
        const l = await OB.post('/api/projects' + (p ? '/' + encodeURIComponent(p.id) : ''), b);
        bootstrap.Modal.getInstance(document.getElementById('ob-modal')).hide();
        if (p) { await refresh(); OB.pollStats(); } else OB.projectChanged(l.items[0]);
      } catch (e) { OB.fail(e); }
    });
  }

  async function act(what) {
    const p = current(), url = '/api/projects/' + encodeURIComponent(p.id);
    if (what === 'edit') editor(p);
    else if (what === 'copy') OB.copy(p.path, OB.t('Path'));
    else if (what === 'reveal') await OB.post(url + '/reveal');
    else if (what === 'open') OB.projectChanged((await OB.post(url + '/open')).items[0]);
    else if (what === 'delete') {
      if (!confirm(T('Delete the project “{name}”? Its folder with all collected traffic and all results is deleted. This cannot be undone.', { name: OB.projectName(p.name) }))) return;
      const l = await OB.api(url, { method: 'DELETE' });
      if (p.active) OB.projectChanged(l.items[0]);
      else { shown = null; OB.toast(OB.t('Project deleted'), 'success'); await refresh(); }
    }
  }

  OB.register('projects', {
    title: 'Projects',
    mount(el) {
      root = el;
      data = detail = shown = null;
      sig = '';
      el.innerHTML = `
        <div class="ob-page-head"><div><h1>${OB.t('Projects')}</h1><div class="sub">${OB.t('Every assessment has its own folder. Collected traffic, code and results stay there until you delete them, also when Burp is closed.')}</div></div>
          <button class="btn btn-sm btn-accent" id="pj-new" disabled>${OB.t('New project')}</button></div>
        <div class="alert alert-warning small py-2" id="pj-memory" hidden>${OB.t('Nothing is saved in this session: everything is lost when it ends.')}</div>
        <div class="row g-3"><div class="col-xl-5"><div id="pj-list" class="project-list"></div></div><div class="col-xl-7"><div id="pj-detail"></div>
          <div class="small text-body-secondary mt-2">${OB.t('The folder holds requests and responses as they were captured, including login cookies. Protect it like a Burp project file and delete the project when it is no longer needed.')}</div></div></div>`;
      el.addEventListener('click', async (ev) => {
        const row = ev.target.closest('.project-row'), f = ev.target.closest('[data-folder]'), it = ev.target.closest('[data-open]'), b = ev.target.closest('[data-do]');
        try {
          if (ev.target.closest('#pj-new')) editor(null);
          else if (b) { b.disabled = true; try { await act(b.dataset.do); } finally { b.disabled = false; } }
          else if (it) {
            const k = it.dataset.open, x = it.dataset.item;
            OB.go(FOLDERS[k].view, k === 'traffic' ? { host: x.replace(/:\d+$/, '') } : k === 'audits' ? {} : { result: x });
          } else if (f) {
            if (open.has(f.dataset.folder)) open.delete(f.dataset.folder); else open.add(f.dataset.folder);
            renderDetail();
            OB.$(root, `[data-folder="${f.dataset.folder}"]`).focus();
          } else if (row && row.dataset.id !== shown) {
            shown = row.dataset.id;
            render();
            OB.$(root, `[data-id="${CSS.escape(shown)}"]`).focus();
            await loadDetail();
          }
        } catch (e) { OB.fail(e); }
      });
      poll = OB.poller(refresh, 3000);
    },
    unmount() { if (poll) poll.stop(); poll = null; root = null; },
  });
})();
