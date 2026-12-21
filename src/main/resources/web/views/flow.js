/* Flow: page → API (Referer) and API → API (same session, time window) call graph. */
(function () {
  'use strict';
  const OB = window.OB;
  let root = null, cy = null, endpoints = [];

  function style() {
    const dark = OB.isDark();
    const text = dark ? '#dee2e6' : '#212529';
    return [
      { selector: 'node', style: {
        label: 'data(label)', color: text, 'font-size': 10, 'text-wrap': 'ellipsis', 'text-max-width': 150,
        'text-valign': 'bottom', 'text-halign': 'center', 'text-margin-y': 7, 'min-zoomed-font-size': 6,
        'text-background-color': dark ? '#212529' : '#ffffff', 'text-background-opacity': 0.92, 'text-background-padding': 3,
        'text-background-shape': 'round-rectangle', 'text-border-opacity': 0,
      } },
      { selector: 'node[kind="api"]', style: { shape: 'ellipse', 'background-color': '#1c7ed6', width: 'mapData(count, 1, 50, 18, 42)', height: 'mapData(count, 1, 50, 18, 42)' } },
      { selector: 'node[kind="page"]', style: { shape: 'round-rectangle', 'background-color': '#0ca678', width: 30, height: 20 } },
      { selector: 'node[kind="host"]', style: { shape: 'rectangle', 'background-color': '#5f3dc4', width: 34, height: 22 } },
      { selector: 'edge', style: { width: 'mapData(count, 1, 30, 1, 5)', 'curve-style': 'bezier', 'target-arrow-shape': 'triangle', 'arrow-scale': 0.8,
        'line-color': dark ? '#6c757d' : '#adb5bd', 'target-arrow-color': dark ? '#6c757d' : '#adb5bd', opacity: 0.8 } },
      { selector: 'edge[kind="chain"]', style: { 'line-color': '#f08c00', 'target-arrow-color': '#f08c00', 'line-style': 'dashed' } },
      { selector: 'edge[kind="navigate"]', style: { 'line-color': '#1c7ed6', 'target-arrow-color': '#1c7ed6' } },
      { selector: ':selected', style: { 'border-width': 3, 'border-color': '#fab005' } },
      { selector: '.faded', style: { opacity: 0.15 } },
    ];
  }

  function layout(name) {
    const common = { name, animate: false, fit: true, padding: 30 };
    // Wider spacing keeps node labels (drawn below each node) from overlapping neighbouring nodes.
    if (name === 'cose') return { ...common, nodeRepulsion: () => 800000, idealEdgeLength: () => 150, edgeElasticity: () => 100, nodeOverlap: 80, componentSpacing: 120, gravity: 0.5, numIter: 2500, randomize: true };
    if (name === 'breadthfirst') return { ...common, directed: true, spacingFactor: 1.6, avoidOverlap: true, nodeDimensionsIncludeLabels: true };
    if (name === 'concentric') return { ...common, avoidOverlap: true, minNodeSpacing: 70, nodeDimensionsIncludeLabels: true, concentric: (n) => (n.data('kind') === 'api' ? 1 : 2) };
    return common;
  }

  async function load() {
    const q = new URLSearchParams();
    const host = OB.$(root, '#fl-host').value, ep = OB.$(root, '#fl-ep').value;
    if (host) q.set('host', host);
    if (ep) q.set('endpointId', ep);
    q.set('depth', OB.$(root, '#fl-depth').value);
    q.set('windowMs', OB.$(root, '#fl-window').value);
    q.set('minCount', OB.$(root, '#fl-min').value);
    const g = await OB.api('/api/flow/graph?' + q.toString());
    const hs = OB.$(root, '#fl-host');
    if (hs.options.length <= 1) hs.innerHTML = '<option value="">All hosts</option>' + (g.hosts || []).map((h) => `<option ${h === host ? 'selected' : ''}>${OB.esc(h)}</option>`).join('');
    OB.$(root, '#fl-meta').textContent = OB.t('{n} nodes · {e} edges').replace('{n}', g.nodes.length).replace('{e}', g.edges.length)
      + (g.truncated ? ' ' + OB.t('(truncated — filter by host or endpoint)') : '');
    if (cy) cy.destroy();
    const box = OB.$(root, '#flow-cy');
    if (!g.nodes.length) { box.innerHTML = OB.empty(OB.t('No flow data yet for this filter.')); cy = null; return; }
    box.innerHTML = '';
    cy = cytoscape({ container: box, elements: [...g.nodes, ...g.edges], style: style(), wheelSensitivity: 0.25, minZoom: 0.1, maxZoom: 3 });
    OB.flowCy = cy;
    const lay = cy.layout(layout(OB.$(root, '#fl-layout').value));
    lay.one('layoutstop', () => {
      // keep labels readable on large graphs: never fit below 0.8, centre on the busiest node instead
      if (cy.zoom() < 0.8) {
        cy.zoom(0.8);
        const hub = cy.nodes().max((n) => n.degree()).ele;
        cy.center(hub || cy.nodes());
      }
    });
    lay.run();
    cy.on('tap', 'node', (ev) => showNode(ev.target));
    cy.on('tap', (ev) => { if (ev.target === cy) { cy.elements().removeClass('faded'); OB.$(root, '#fl-detail').innerHTML = hint(); } });

    // Drag a node and its whole downstream subtree moves with it (grouped reposition): grabbing a
    // top node repositions every connected child by the same delta, preserving their layout.
    let dragStart = null;
    cy.on('grab', 'node', (ev) => {
      const n = ev.target;
      const p = n.position();
      dragStart = new Map();
      n.successors('node').difference(n).forEach((d) => dragStart.set(d.id(), { x: d.position('x') - p.x, y: d.position('y') - p.y }));
    });
    cy.on('drag', 'node', (ev) => {
      if (!dragStart) return;
      const p = ev.target.position();
      dragStart.forEach((off, id) => { const d = cy.getElementById(id); if (d && d.nonempty()) d.position({ x: p.x + off.x, y: p.y + off.y }); });
    });
    cy.on('free', 'node', () => { dragStart = null; });
  }

  const hint = () => OB.empty(OB.t('Click a node for details. Drag to rearrange, scroll to zoom.'));

  function showNode(n) {
    const hood = n.closedNeighborhood();
    cy.elements().addClass('faded');
    hood.removeClass('faded');
    const d = n.data();
    const incoming = n.incomers('node').map((x) => x.data('label'));
    const outgoing = n.outgoers('node').map((x) => x.data('label'));
    const list = (arr) => (arr.length ? arr.slice(0, 30).map((x) => `<div class="mono small ellipsis" title="${OB.esc(x)}">${OB.esc(x)}</div>`).join('') : '<div class="small text-body-secondary">–</div>');
    OB.$(root, '#fl-detail').innerHTML = `<div class="mb-2"><span class="badge text-bg-${d.kind === 'api' ? 'warning' : d.kind === 'page' ? 'primary' : 'secondary'}">${d.kind}</span>
        <span class="mono">${OB.esc(d.label)}</span></div>
      <dl class="kv mb-2"><dt>${OB.t('Host')}</dt><dd>${OB.esc(d.host)}</dd>${d.url ? `<dt>URL</dt><dd class="mono">${OB.esc(d.url)}</dd>` : ''}<dt>${OB.t('Calls')}</dt><dd>${d.count}</dd></dl>
      <div class="form-label">${OB.t('Called from')} (${incoming.length})</div>${list(incoming)}
      <div class="form-label mt-2">${OB.t('Leads to')} (${outgoing.length})</div>${list(outgoing)}
      ${d.endpointId ? `<div class="d-flex gap-2 mt-3"><button class="btn btn-sm btn-accent" data-a="ep">${OB.t('Open endpoint')}</button><button class="btn btn-sm btn-outline-secondary" data-a="focus">${OB.t('Focus graph here')}</button></div>` : ''}`;
    const ep = OB.$(root, '#fl-detail [data-a="ep"]');
    if (ep) ep.addEventListener('click', () => OB.go('endpoints', { id: d.endpointId }));
    const fo = OB.$(root, '#fl-detail [data-a="focus"]');
    if (fo) fo.addEventListener('click', () => { OB.$(root, '#fl-ep').value = d.endpointId; load(); });
  }

  OB.register('flow', {
    title: 'Flow',
    async mount(el, state) {
      root = el;
      el.innerHTML = `
        <div class="ob-page-head"><div><h1>${OB.t('Flow')}</h1><div class="sub">${OB.t('Which pages call which APIs, and which APIs are chained within a session.')}</div></div>
          <div class="small text-body-secondary"><span class="legend-dot" style="background:#0ca678"></span>${OB.t('page')}
            <span class="legend-dot ms-2" style="background:#5f3dc4"></span>${OB.t('host (no referer)')}
            <span class="legend-dot ms-2" style="background:#1c7ed6;border-radius:50%"></span>${OB.t('API')}
            <span class="legend-dot ms-2" style="background:#f08c00;height:3px"></span>${OB.t('API chain')}</div></div>
        <div class="card mb-3"><div class="card-body py-2 d-flex gap-2 flex-wrap align-items-center">
          <select class="form-select form-select-sm" style="width:auto;max-width:220px" id="fl-host"><option value="">${OB.t('All hosts')}</option></select>
          <select class="form-select form-select-sm" style="width:auto;max-width:340px" id="fl-ep"><option value="">${OB.t('All endpoints')}</option></select>
          <label class="small">${OB.t('Depth')}</label><select class="form-select form-select-sm" style="width:auto" id="fl-depth"><option>1</option><option selected>2</option><option>3</option></select>
          <label class="small">${OB.t('Chain window')}</label><select class="form-select form-select-sm" style="width:auto" id="fl-window"><option value="1000">1s</option><option value="3000" selected>3s</option><option value="10000">10s</option><option value="0">${OB.t('off')}</option></select>
          <label class="small">${OB.t('Min calls')}</label><input type="number" class="form-control form-control-sm" style="width:70px" id="fl-min" value="1" min="1">
          <select class="form-select form-select-sm" style="width:auto" id="fl-layout"><option value="cose">${OB.t('Force')}</option><option value="breadthfirst">${OB.t('Hierarchy')}</option><option value="concentric">${OB.t('Concentric')}</option></select>
          <button class="btn btn-sm btn-outline-secondary" id="fl-fit">${OB.t('Fit')}</button><button class="btn btn-sm btn-accent" id="fl-reload">${OB.t('Refresh')}</button>
          <span class="ms-auto small text-body-secondary" id="fl-meta"></span>
        </div></div>
        <div class="row g-3"><div class="col-xl-9"><div id="flow-cy"></div></div>
          <div class="col-xl-3"><div class="card"><div class="card-header">${OB.t('Details')}</div><div class="card-body" id="fl-detail">${hint()}</div></div></div></div>`;
      try {
        endpoints = (await OB.api('/api/endpoints')).items;
        OB.$(el, '#fl-ep').innerHTML = '<option value="">All endpoints</option>' + endpoints.map((e) => `<option value="${e.id}">${OB.esc(e.method + ' ' + e.host + e.path)}</option>`).join('');
        if (state.endpointId) OB.$(el, '#fl-ep').value = state.endpointId;
        await load();
        if (state.host && !state.endpointId) { OB.$(el, '#fl-host').value = state.host; await load(); }
      } catch (e) { OB.fail(e); }
      ['#fl-host', '#fl-ep', '#fl-depth', '#fl-window', '#fl-min', '#fl-layout'].forEach((s) => OB.$(el, s).addEventListener('change', () => load().catch(OB.fail)));
      OB.$(el, '#fl-reload').addEventListener('click', () => load().catch(OB.fail));
      OB.$(el, '#fl-fit').addEventListener('click', () => cy && cy.fit(undefined, 30));
    },
    onTheme() { if (cy) cy.style(style()); },
    unmount() { if (cy) cy.destroy(); cy = null; root = null; },
  });
})();
