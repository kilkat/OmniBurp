/* Overview: totals, host / status / method distribution and recent activity. Updates live. */
(function () {
  'use strict';
  const OB = window.OB;
  let charts = [];

  function destroy() { charts.forEach((c) => c.destroy()); charts = []; }

  function colors() {
    const dark = OB.isDark();
    return { grid: dark ? 'rgba(255,255,255,.08)' : 'rgba(0,0,0,.08)', text: dark ? '#adb5bd' : '#495057' };
  }

  function statusClassCounts(statuses) {
    const out = { '2xx': 0, '3xx': 0, '4xx': 0, '5xx': 0, other: 0 };
    Object.entries(statuses || {}).forEach(([k, v]) => {
      const c = k[0] + 'xx';
      if (out[c] !== undefined) out[c] += v; else out.other += v;
    });
    return out;
  }

  function render(root, s) {
    destroy();
    const hosts = Object.entries(s.hosts || {}).sort((a, b) => b[1] - a[1]).slice(0, 10);
    const flags = Object.entries(s.flags || {}).sort((a, b) => b[1] - a[1]);
    root.innerHTML = `
      <div class="ob-page-head"><div><h1>${OB.t('Overview')}</h1><div class="sub">${OB.t('Traffic collected from the Burp proxy, updated live.')} ${OB.esc(OB.scopeHint(s))}</div></div>
        <div class="d-flex gap-2"><a class="btn btn-sm btn-outline-secondary" href="#/endpoints">${OB.t('Browse endpoints')}</a>
        <a class="btn btn-sm btn-accent" href="#/export">${OB.t('Export OpenAPI')}</a></div></div>
      <div class="row g-3 mb-3">
        ${[['Endpoints', s.endpoints], ['API exchanges', s.exchanges], ['Pages', s.pages], ['Hosts', Object.keys(s.hosts || {}).length], ['Sessions', s.sessions]]
          .map(([l, v]) => `<div class="col"><div class="card stat-card"><div class="card-body py-3"><div class="value">${OB.fmt(v)}</div><div class="label">${OB.t(l)}</div></div></div></div>`).join('')}
      </div>
      <div class="kind-chips mb-3">${OB.KINDS.filter((k) => (s.kinds || {})[k]).map((k) => `<span class="kind-chip on">${OB.t(k)} <b>${s.kinds[k]}</b></span>`).join('')}</div>
      <div class="row g-3 mb-3">
        <div class="col-lg-6"><div class="card h-100"><div class="card-header">${OB.t('Hits by host')}</div><div class="card-body"><div class="chart-box"><canvas id="ov-hosts"></canvas></div></div></div></div>
        <div class="col-lg-3"><div class="card h-100"><div class="card-header">${OB.t('Status classes')}</div><div class="card-body"><div class="chart-box"><canvas id="ov-status"></canvas></div></div></div></div>
        <div class="col-lg-3"><div class="card h-100"><div class="card-header">${OB.t('Methods')}</div><div class="card-body"><div class="chart-box"><canvas id="ov-methods"></canvas></div></div></div></div>
      </div>
      <div class="row g-3">
        <div class="col-lg-4"><div class="card h-100"><div class="card-header">${OB.t('Security flags')}</div><div class="card-body">
          ${flags.length ? flags.map(([f, n]) => `<div class="d-flex justify-content-between align-items-center py-1 border-bottom">${OB.flagBadge(f)}<span class="mono">${n}</span></div>`).join('')
            : OB.empty(OB.t('No flags yet'))}
          <div class="small text-body-secondary mt-2">${OB.t('Click a flag in Endpoints to filter by it.')}</div></div></div></div>
        <div class="col-lg-8"><div class="card h-100"><div class="card-header">${OB.t('Recent activity')}</div><div class="card-body p-0 scroll-y" style="max-height:330px">
          ${(s.recent || []).length ? `<table class="table table-sm table-hover"><thead><tr><th>${OB.t('When')}</th><th>${OB.t('Kind')}</th><th>${OB.t('Method')}</th><th>${OB.t('Host')}</th><th>${OB.t('Path')}</th><th>${OB.t('Status')}</th><th>${OB.t('Session')}</th></tr></thead><tbody>
            ${s.recent.map((c) => `<tr><td class="text-nowrap">${OB.ago(c.ts)}</td><td><span class="badge text-bg-${c.kind === 'page' ? 'secondary' : 'primary'}">${OB.t(c.kind)}</span></td>
              <td>${OB.methodBadge(c.method)}</td><td class="ellip" style="width:22%">${OB.esc(c.host)}</td><td class="ellip mono" style="width:40%" title="${OB.esc(c.path)}">${OB.esc(c.path)}</td>
              <td>${OB.statusBadge(c.status)}</td><td class="mono small">${OB.esc(c.sessionTag)}</td></tr>`).join('')}</tbody></table>`
            : OB.empty(OB.t("Nothing captured yet. Make sure Burp's proxy is intercepting the browser traffic."))}
        </div></div></div>
      </div>`;
    const c = colors();
    const common = { responsive: true, maintainAspectRatio: false, animation: false, plugins: { legend: { labels: { color: c.text } } } };
    const scales = { x: { ticks: { color: c.text }, grid: { color: c.grid } }, y: { ticks: { color: c.text }, grid: { color: c.grid } } };
    if (hosts.length) {
      charts.push(new Chart(root.querySelector('#ov-hosts'), {
        type: 'bar',
        data: { labels: hosts.map((h) => h[0]), datasets: [{ label: 'hits', data: hosts.map((h) => h[1]), backgroundColor: '#1c7ed6' }] },
        options: { ...common, indexAxis: 'y', plugins: { legend: { display: false } }, scales },
      }));
    }
    const sc = statusClassCounts(s.statuses);
    charts.push(new Chart(root.querySelector('#ov-status'), {
      type: 'doughnut',
      data: { labels: Object.keys(sc), datasets: [{ data: Object.values(sc), backgroundColor: ['#2f9e44', '#1c7ed6', '#f08c00', '#e03131', '#868e96'], borderWidth: 0 }] },
      options: { ...common, plugins: { legend: { position: 'bottom', labels: { color: c.text, boxWidth: 10 } } } },
    }));
    const m = Object.entries(s.methods || {});
    charts.push(new Chart(root.querySelector('#ov-methods'), {
      type: 'bar',
      data: { labels: m.map((x) => x[0]), datasets: [{ data: m.map((x) => x[1]), backgroundColor: '#1c7ed6' }] },
      options: { ...common, plugins: { legend: { display: false } }, scales },
    }));
  }

  let rootEl = null;
  OB.register('overview', {
    title: 'Overview',
    async mount(root) {
      rootEl = root;
      root.innerHTML = OB.empty(OB.t('Loading…'));
      try { render(root, await OB.api('/api/stats')); } catch (e) { root.innerHTML = `<div class="alert alert-danger">${OB.esc(e.message)}</div>`; }
    },
    onData(s) { if (rootEl) render(rootEl, s); },
    onTheme() { if (rootEl && OB.stats) render(rootEl, OB.stats); },
    unmount() { destroy(); rootEl = null; },
  });
})();
