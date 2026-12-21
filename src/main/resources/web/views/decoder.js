/* Decoder: "magic" auto-decode (layered URL / Base64 / hex / HTML / unicode / gzip / JWT …) plus a manual transform chain. */
(function () {
  'use strict';
  const OB = window.OB;
  let root = null, ops = {}, chain = [], lastInput = null;
  const $ = (s) => OB.$(root, s);

  function stepHtml(s, i) {
    return `<div class="dec-step"><div class="d-flex align-items-center gap-2"><span class="codec">${i + 1}. ${OB.esc(s.codec || s.label || s.op)}</span>
      <span class="small text-body-secondary">${s.bytes} bytes${s.binary ? ' · binary (hexdump)' : ''}</span>
      <button class="btn btn-sm btn-link p-0 ms-auto" data-copy="${i}">copy</button></div>${OB.raw(s.output)}</div>`;
  }

  async function magic() {
    const input = $('#dc-in').value;
    if (input === lastInput) return;
    lastInput = input;
    const box = $('#dc-magic');
    if (!input.trim()) { box.innerHTML = OB.empty(OB.t('Paste or select encoded text — the layers are peeled off automatically.')); $('#dc-chain-label').textContent = ''; return; }
    let r;
    try { r = await OB.post('/api/decode/magic', { input }); } catch (e) { box.innerHTML = `<div class="alert alert-danger py-2">${OB.esc(e.message)}</div>`; return; }
    if (!root || input !== $('#dc-in').value) return;
    $('#dc-chain-label').textContent = r.chain || '';
    const hints = (r.hints || []).map((h) => `<span class="badge text-bg-info me-1">${OB.esc(h)}</span>`).join('');
    box.innerHTML = (r.steps.length ? '' : `<div class="alert alert-secondary py-2 small">${OB.t('Nothing to decode — this does not look encoded.')}</div>`)
      + (hints ? `<div class="mb-2">${hints}</div>` : '')
      + r.steps.map(stepHtml).join('')
      + (r.steps.length ? `<div class="d-flex gap-2"><button class="btn btn-sm btn-outline-secondary" id="dc-use">${OB.t('Use result as input')}</button>
          <button class="btn btn-sm btn-outline-secondary" id="dc-tomanual">${OB.t('Open chain in manual mode')}</button></div>` : '');
    box.onclick = (ev) => {
      const c = ev.target.closest('[data-copy]');
      if (c) OB.copy(r.steps[Number(c.dataset.copy)].output, 'Output');
      if (ev.target.id === 'dc-use') { $('#dc-in').value = r.output; magic(); }
      if (ev.target.id === 'dc-tomanual') {
        chain = r.steps.map((s) => codecToOp(s.codec)).filter(Boolean);
        renderChain();
        transform();
      }
    };
  }

  /** Maps a magic codec name onto a manual operation, where one exists. */
  function codecToOp(c) {
    const m = { url: 'url-decode', base64: 'base64-decode', base64url: 'base64-decode', hex: 'hex-decode', html: 'html-decode',
      'unicode-escape': 'unicode-unescape', gzip: 'gzip-decompress', zlib: 'zlib-inflate', 'json-pretty': 'json-pretty' };
    return m[c] || m[String(c).split(/[ (]/)[0]];
  }

  function renderChain() {
    $('#dc-chain').innerHTML = chain.length ? chain.map((op, i) => `<span class="chip">${OB.esc(ops[op] || op)} <a href="#" class="text-danger text-decoration-none" data-rm="${i}">×</a></span>`).join(' ')
      : `<span class="small text-body-secondary">${OB.t('Click operations below to build a chain.')}</span>`;
  }

  async function transform() {
    const box = $('#dc-manual');
    if (!chain.length) { box.innerHTML = ''; return; }
    try {
      const r = await OB.post('/api/decode/transform', { input: $('#dc-in').value, ops: chain });
      box.innerHTML = r.steps.map(stepHtml).join('') + `<div class="d-flex gap-2"><button class="btn btn-sm btn-outline-secondary" data-m="use">${OB.t('Use result as input')}</button>
        <button class="btn btn-sm btn-outline-secondary" data-m="copy">${OB.t('Copy result')}</button>${r.binary ? `<button class="btn btn-sm btn-outline-secondary" data-m="b64">${OB.t('Copy as Base64')}</button>` : ''}</div>`;
      box.onclick = (ev) => {
        const c = ev.target.closest('[data-copy]');
        if (c) OB.copy(r.steps[Number(c.dataset.copy)].output, 'Output');
        const m = ev.target.closest('[data-m]');
        if (!m) return;
        if (m.dataset.m === 'use') { $('#dc-in').value = r.binary ? r.base64 : r.output; chain = []; renderChain(); box.innerHTML = ''; magic(); }
        if (m.dataset.m === 'copy') OB.copy(r.output, 'Result');
        if (m.dataset.m === 'b64') OB.copy(r.base64, 'Base64');
      };
    } catch (e) { box.innerHTML = `<div class="alert alert-danger py-2">${OB.esc(e.message)}</div>`; }
  }

  OB.register('decoder', {
    title: 'Decoder',
    async mount(el, state) {
      root = el;
      lastInput = null;
      el.innerHTML = `
        <div class="ob-page-head"><div><h1>${OB.t('Decoder')}</h1><div class="sub">${OB.t('Smart decode detects and unwraps nested encodings. Select text in any request / response viewer and press Decode selection to land here.')}</div></div></div>
        <div class="card mb-3"><div class="card-body">
          <textarea class="form-control mono" rows="5" id="dc-in" spellcheck="false" placeholder="e.g. JTdCJTIydXNlciUyMiUzQSUyMmFkbWluJTIyJTdE"></textarea>
        </div></div>
        <div class="row g-3">
          <div class="col-xl-6"><div class="card"><div class="card-header d-flex">${OB.t('Smart decode')} <span class="ms-auto mono small text-body-secondary" id="dc-chain-label"></span></div>
            <div class="card-body" id="dc-magic"></div></div></div>
          <div class="col-xl-6"><div class="card"><div class="card-header d-flex align-items-center">${OB.t('Manual chain')}
              <button class="btn btn-sm btn-link ms-auto p-0" id="dc-clear">${OB.t('clear')}</button></div>
            <div class="card-body"><div class="mb-2" id="dc-chain"></div><div class="mb-3" id="dc-ops"></div><div id="dc-manual"></div></div></div></div>
        </div>`;
      let timer = null;
      $('#dc-in').addEventListener('input', () => {
        clearTimeout(timer);
        timer = setTimeout(() => { magic(); if (chain.length) transform(); }, 300);
      });
      $('#dc-ops').addEventListener('click', (ev) => {
        const b = ev.target.closest('[data-op]');
        if (!b) return;
        chain.push(b.dataset.op);
        renderChain();
        transform();
      });
      $('#dc-chain').addEventListener('click', (ev) => {
        const r = ev.target.closest('[data-rm]');
        if (!r) return;
        ev.preventDefault();
        chain.splice(Number(r.dataset.rm), 1);
        renderChain();
        transform();
      });
      $('#dc-clear').addEventListener('click', () => { chain = []; renderChain(); transform(); });
      try {
        ops = await OB.api('/api/decode/ops');
        const groups = { Decode: [], Encode: [], Other: [] };
        Object.entries(ops).forEach(([k, label]) => {
          const g = /decode|unescape|decompress|inflate/.test(k) ? 'Decode' : /encode|escape|compress/.test(k) ? 'Encode' : 'Other';
          groups[g].push(`<button class="btn btn-sm btn-outline-secondary me-1 mb-1" data-op="${k}">${OB.esc(label)}</button>`);
        });
        $('#dc-ops').innerHTML = Object.entries(groups).map(([g, b]) => `<div class="small text-body-secondary mb-1">${g}</div><div class="mb-2">${b.join('')}</div>`).join('');
      } catch (e) { OB.fail(e); }
      renderChain();
      if (state.input) $('#dc-in').value = state.input;
      magic();
    },
    unmount() { root = null; },
  });
})();
