/* JWT: tokens seen in traffic, decode, edit & re-sign (HS / RS / ES / PS / none), verify, crack, attack variants, replay. */
(function () {
  'use strict';
  const OB = window.OB;
  const ALGS = ['HS256', 'HS384', 'HS512', 'RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512', 'ES256', 'ES384', 'ES512', 'none'];
  let root = null, tokens = [], endpoints = [], current = null;

  const $ = (s) => OB.$(root, s);

  function colored(t) {
    const [h, p, s] = String(t || '').split('.');
    if (p === undefined) return OB.esc(t);
    return `<span class="jwt-h">${OB.esc(h)}</span>.<span class="jwt-p">${OB.esc(p)}</span>.<span class="jwt-s">${OB.esc(s || '')}</span>`;
  }

  function renderTokens() {
    const box = $('#jw-tokens');
    $('#jw-tcount').textContent = tokens.length ? `(${tokens.length})` : '';
    if (!tokens.length) { box.innerHTML = OB.empty(OB.t('No JWT seen in proxied traffic yet. Paste one on the right.')); return; }
    const now = Date.now() / 1000;
    box.innerHTML = tokens.map((t, i) => `<div class="picker-row" data-t="${i}" style="cursor:pointer">
        <span class="badge text-bg-${String(t.alg).toLowerCase() === 'none' ? 'danger' : 'secondary'}">${OB.esc(t.alg || '?')}</span>
        <div class="path"><span class="ellipsis mono">${OB.esc(t.subject || '(no sub)')} · ${OB.esc(t.location)}</span>
          <span class="host ellipsis">${t.endpoints.length} endpoint(s) · ${t.count}× · ${OB.ago(t.lastSeen)}${t.expires ? (t.expires < now ? ' · <span class="text-danger">expired</span>' : '') : ' · no exp'}</span></div></div>`).join('');
  }

  function replayTargets() {
    const ids = current && current.endpoints ? current.endpoints : [];
    const withJwt = endpoints.filter((e) => (e.flags || []).includes('jwt'));
    // where this token was seen first, then GETs (safe to replay), then by path
    const rank = (e) => (ids.includes(e.id) ? 0 : 2) + (e.method === 'GET' ? 0 : 1);
    const list = withJwt.slice().sort((a, b) => rank(a) - rank(b) || a.path.localeCompare(b.path));
    const sel = $('#jw-ep');
    const cur = sel.value;
    sel.innerHTML = list.length ? list.map((e) => `<option value="${e.id}" ${e.id === cur ? 'selected' : ''}>${OB.esc(e.method)} ${OB.esc(e.host)}${OB.esc(e.path)}${ids.includes(e.id) ? ' ★' : ''}</option>`).join('')
      : `<option value="">${OB.t('No captured request carries a JWT')}</option>`;
  }

  async function decode(token, meta) {
    token = (token || '').trim().replace(/^Bearer\s+/i, '');
    $('#jw-in').value = token;
    if (!token) return;
    let v;
    try { v = await OB.post('/api/jwt/decode', { token }); } catch (e) { $('#jw-view').innerHTML = `<div class="alert alert-danger py-2">${OB.esc(e.message)}</div>`; return; }
    current = Object.assign({ token }, meta || {});
    $('#jw-colored').innerHTML = colored(token);
    $('#jw-h').value = JSON.stringify(v.header, null, 2);
    $('#jw-p').value = JSON.stringify(v.payload, null, 2);
    const alg = String(v.alg || 'HS256');
    $('#jw-alg').value = ALGS.find((a) => a.toLowerCase() === alg.toLowerCase()) || 'HS256';
    $('#jw-view').innerHTML = `<dl class="kv mb-0"><dt>alg</dt><dd class="mono">${OB.esc(v.alg)}</dd>
        ${Object.entries(v.times || {}).map(([k, t]) => `<dt>${k}</dt><dd class="mono">${OB.esc(t)}</dd>`).join('')}
        ${v.expiresIn !== undefined ? `<dt>expires</dt><dd>${v.expired ? '<span class="text-danger">expired</span>' : 'in ' + Math.round(v.expiresIn / 60) + ' min'}</dd>` : ''}
        <dt>signature</dt><dd class="mono small">${OB.esc(v.signature || '(empty)')}</dd></dl>
      ${(v.warnings || []).map((w) => `<div class="alert alert-warning py-1 px-2 small my-1">${OB.esc(w)}</div>`).join('')}`;
    $('#jw-out').innerHTML = '';
    replayTargets();
  }

  function editedJson(sel, what) {
    const txt = $(sel).value;
    try { return JSON.stringify(JSON.parse(txt)); } catch (e) { throw new Error(what + ' is not valid JSON: ' + e.message); }
  }

  function setClaim(fn) {
    try {
      const p = JSON.parse($('#jw-p').value);
      fn(p);
      $('#jw-p').value = JSON.stringify(p, null, 2);
    } catch (e) { OB.toast(OB.t('Payload is not valid JSON'), 'warning'); }
  }

  function showOut(token, title) {
    $('#jw-out').innerHTML = `<div class="form-label mt-2 d-flex align-items-center gap-2">${OB.esc(title)}
        <button class="btn btn-sm btn-link p-0" data-o="copy">copy</button><button class="btn btn-sm btn-link p-0" data-o="use">decode this</button>
        <button class="btn btn-sm btn-link p-0" data-o="replay">replay ▸</button></div>
      <div class="jwt-token raw p-2 rounded" style="background:var(--bs-tertiary-bg)">${colored(token)}</div>`;
    $('#jw-out').dataset.token = token;
  }

  async function sign() {
    try {
      const body = { headerText: editedJson('#jw-h', 'Header'), payloadText: editedJson('#jw-p', 'Payload'), alg: $('#jw-alg').value,
        key: $('#jw-key').value, secretBase64: $('#jw-b64').checked };
      const r = await OB.post('/api/jwt/sign', body);
      showOut(r.token, `Signed (${body.alg})`);
    } catch (e) { OB.fail(e); }
  }

  async function replay(token) {
    const endpointId = $('#jw-ep').value;
    if (!endpointId) return OB.toast(OB.t('No captured request with a JWT to replay'), 'warning');
    const box = $('#jw-replay');
    box.innerHTML = OB.empty(OB.t('Sending…'));
    try {
      const r = await OB.post('/api/jwt/replay', { endpointId, token, original: current && current.token && current.endpoints ? current.token : '' });
      const same = r.status === r.originalStatus;
      box.innerHTML = `<div class="mb-2">${OB.statusBadge(r.status)} in ${r.ms} ms · captured request answered ${OB.statusBadge(r.originalStatus)}
          ${r.status >= 200 && r.status < 300 ? `<span class="badge text-bg-${same ? 'danger' : 'warning'} ms-1">${same ? 'accepted' : 'different status'}</span>` : '<span class="badge text-bg-success ms-1">rejected</span>'}</div>
        ${OB.reqResp(r.request, r.response)}`;
    } catch (e) {
      // The chosen endpoint may carry a different token than the one being edited: fall back to "first JWT in the request".
      if (/original token/.test(e.message)) {
        try {
          const r = await OB.post('/api/jwt/replay', { endpointId, token });
          box.innerHTML = `<div class="mb-2">${OB.statusBadge(r.status)} in ${r.ms} ms · captured ${OB.statusBadge(r.originalStatus)}</div>${OB.reqResp(r.request, r.response)}`;
          return;
        } catch (e2) { e = e2; }
      }
      box.innerHTML = `<div class="alert alert-danger py-2">${OB.esc(e.message)}</div>`;
    }
  }

  async function attacks() {
    const token = $('#jw-in').value.trim();
    if (!token) return OB.toast(OB.t('Decode a token first'), 'warning');
    const box = $('#jw-attacks');
    try {
      const list = await OB.post('/api/jwt/attacks', { token, publicKey: $('#jw-pub').value });
      box.innerHTML = `<table class="table table-sm" style="table-layout:fixed"><tbody>${list.map((a, i) => `<tr>
          <td style="width:32%"><div class="fw-semibold small">${OB.esc(a.name)}</div><div class="small text-body-secondary">${OB.esc(a.description)}</div></td>
          <td class="mono small" style="word-break:break-all">${OB.esc(a.token.length > 220 ? a.token.slice(0, 220) + '…' : a.token)}</td>
          <td style="width:120px" class="text-end"><button class="btn btn-sm btn-outline-secondary" data-atk="${i}" data-a="copy">Copy</button>
            <button class="btn btn-sm btn-accent" data-atk="${i}" data-a="replay">Replay</button></td></tr>`).join('')}</tbody></table>`;
      box.onclick = (ev) => {
        const b = ev.target.closest('[data-atk]');
        if (!b) return;
        const a = list[Number(b.dataset.atk)];
        if (b.dataset.a === 'copy') OB.copy(a.token, 'Token');
        else replay(a.token);
      };
    } catch (e) { OB.fail(e); }
  }

  OB.register('jwt', {
    title: 'JWT',
    async mount(el, state) {
      root = el;
      el.innerHTML = `
        <div class="ob-page-head"><div><h1>JWT</h1><div class="sub">${OB.t('Decode tokens seen in traffic, edit claims, re-sign, crack weak secrets and replay forged variants against the captured request.')}</div></div></div>
        <div class="row g-3">
          <div class="col-xl-3"><div class="card"><div class="card-header">${OB.t('Seen in traffic')} <span class="text-body-secondary" id="jw-tcount"></span></div>
            <div class="card-body p-2 scroll-y" style="max-height:calc(100vh - 200px)" id="jw-tokens"></div></div></div>
          <div class="col-xl-9">
            <div class="card mb-3"><div class="card-header">${OB.t('Token')}</div><div class="card-body">
              <textarea class="form-control mono decodable" rows="3" id="jw-in" placeholder="${OB.t("Paste a JWT (with or without 'Bearer ')")}"></textarea>
              <div class="jwt-token mt-2" id="jw-colored"></div>
              <div class="row g-3 mt-1">
                <div class="col-lg-4"><div class="form-label">${OB.t('Header')}</div><textarea class="form-control mono" rows="7" id="jw-h" spellcheck="false"></textarea></div>
                <div class="col-lg-5"><div class="form-label d-flex gap-2">${OB.t('Payload')}
                    <span class="ms-auto small"><a href="#" data-claim="exp1h">${OB.t('exp +1h')}</a> · <a href="#" data-claim="expPast">${OB.t('exp in past')}</a> · <a href="#" data-claim="noexp">${OB.t('remove exp')}</a></span></div>
                  <textarea class="form-control mono" rows="7" id="jw-p" spellcheck="false"></textarea></div>
                <div class="col-lg-3" id="jw-view"></div>
              </div></div></div>
            <div class="row g-3">
              <div class="col-lg-6"><div class="card h-100"><div class="card-header">${OB.t('Sign · verify · crack')}</div><div class="card-body">
                <div class="row g-2">
                  <div class="col-5"><div class="form-label">${OB.t('Algorithm')}</div><select class="form-select form-select-sm" id="jw-alg">${ALGS.map((a) => `<option>${a}</option>`).join('')}</select></div>
                  <div class="col-7 d-flex align-items-end gap-1 flex-wrap"><button class="btn btn-sm btn-outline-secondary" data-gen="rsa">${OB.t('New RSA key')}</button>
                    <button class="btn btn-sm btn-outline-secondary" data-gen="ec">${OB.t('New EC key')}</button></div>
                  <div class="col-12"><div class="form-label">${OB.t('Secret (HS*) or PEM private key (RS / PS / ES)')}</div>
                    <textarea class="form-control mono" rows="3" id="jw-key" spellcheck="false" placeholder="${OB.t('secret')}"></textarea>
                    <div class="form-check mt-1"><input class="form-check-input" type="checkbox" id="jw-b64"><label class="form-check-label small" for="jw-b64">${OB.t('Secret is Base64')}</label></div></div>
                  <div class="col-12 d-flex gap-2 flex-wrap"><button class="btn btn-sm btn-accent" id="jw-sign">${OB.t('Sign')}</button>
                    <button class="btn btn-sm btn-outline-secondary" id="jw-verify">${OB.t('Verify original')}</button>
                    <button class="btn btn-sm btn-outline-secondary" id="jw-crack">${OB.t('Crack HMAC secret')}</button></div>
                  <div class="col-12"><details><summary class="small">${OB.t('Extra candidate secrets for cracking')}</summary>
                    <textarea class="form-control mono mt-1" rows="3" id="jw-words" placeholder="${OB.t('one per line (added to the built-in list)')}"></textarea></details></div>
                  <div class="col-12" id="jw-keyinfo"></div>
                  <div class="col-12" id="jw-out"></div>
                </div></div></div></div>
              <div class="col-lg-6"><div class="card h-100"><div class="card-header">${OB.t('Attack variants')}</div><div class="card-body">
                <div class="form-label">${OB.t('Server public key (optional, enables HS256 key-confusion)')}</div>
                <textarea class="form-control mono" rows="2" id="jw-pub" placeholder="-----BEGIN PUBLIC KEY-----"></textarea>
                <button class="btn btn-sm btn-accent mt-2" id="jw-atk">${OB.t('Generate variants')}</button>
                <div class="mt-2 scroll-y" style="max-height:300px" id="jw-attacks"></div></div></div></div>
            </div>
            <div class="card mt-3"><div class="card-header d-flex align-items-center gap-2">${OB.t('Replay against')}
              <select class="form-select form-select-sm" style="max-width:520px" id="jw-ep"></select>
              <span class="small text-body-secondary">${OB.t('★ = request where this token was seen')}</span></div>
              <div class="card-body" id="jw-replay">${OB.empty(OB.t('Sign a token or pick an attack variant, then press replay. The JWT in the captured request is swapped for it.'))}</div></div>
          </div>
        </div>`;
      $('#jw-tokens').addEventListener('click', (ev) => {
        const r = ev.target.closest('[data-t]');
        if (r) { const t = tokens[Number(r.dataset.t)]; decode(t.token, t); }
      });
      let timer = null;
      $('#jw-in').addEventListener('input', () => { clearTimeout(timer); timer = setTimeout(() => decode($('#jw-in').value), 400); });
      el.addEventListener('click', (ev) => {
        const c = ev.target.closest('[data-claim]');
        if (c) {
          ev.preventDefault();
          const now = Math.floor(Date.now() / 1000);
          if (c.dataset.claim === 'exp1h') setClaim((p) => { p.exp = now + 3600; });
          if (c.dataset.claim === 'expPast') setClaim((p) => { p.exp = now - 3600; });
          if (c.dataset.claim === 'noexp') setClaim((p) => { delete p.exp; });
        }
        const o = ev.target.closest('[data-o]');
        if (o) {
          const t = $('#jw-out').dataset.token;
          if (o.dataset.o === 'copy') OB.copy(t, 'Token');
          if (o.dataset.o === 'use') decode(t);
          if (o.dataset.o === 'replay') replay(t);
        }
      });
      OB.$$(el, '[data-gen]').forEach((b) => b.addEventListener('click', async () => {
        try {
          const k = await OB.post('/api/jwt/keygen', { type: b.dataset.gen });
          $('#jw-key').value = k.privatePem;
          $('#jw-alg').value = k.alg;
          setHeader((h) => { h.alg = k.alg; });
          $('#jw-keyinfo').innerHTML = `<details open><summary class="small">${OB.esc(k.type)} public key / JWK (for jwk-injection or to host as jku)</summary>${OB.raw(k.publicPem)}${OB.raw(JSON.stringify(k.jwk, null, 2))}</details>`;
        } catch (e) { OB.fail(e); }
      }));
      $('#jw-alg').addEventListener('change', () => setHeader((h) => { h.alg = $('#jw-alg').value; }));
      $('#jw-sign').addEventListener('click', sign);
      $('#jw-verify').addEventListener('click', async () => {
        try {
          const r = await OB.post('/api/jwt/verify', { token: $('#jw-in').value.trim(), key: $('#jw-key').value, secretBase64: $('#jw-b64').checked });
          OB.toast(r.valid ? OB.t('Signature valid with this key') : OB.t('Signature does NOT verify with this key'), r.valid ? 'success' : 'warning');
        } catch (e) { OB.fail(e); }
      });
      $('#jw-crack').addEventListener('click', async () => {
        const btn = $('#jw-crack');
        btn.disabled = true;
        try {
          const r = await OB.post('/api/jwt/crack', { token: $('#jw-in').value.trim(), words: $('#jw-words').value });
          if (r.found) { $('#jw-key').value = r.secret; $('#jw-b64').checked = false; OB.toast(`Secret found: "${r.secret}" (${r.tried} tried, ${r.ms} ms)`, 'success'); }
          else OB.toast(`Not found in ${r.tried} candidates`, 'warning');
        } catch (e) { OB.fail(e); } finally { btn.disabled = false; }
      });
      $('#jw-atk').addEventListener('click', attacks);
      try {
        const [t, eps] = await Promise.all([OB.api('/api/jwt/tokens'), OB.api('/api/endpoints')]);
        tokens = t;
        endpoints = eps.items || [];
        renderTokens();
        replayTargets();
        if (state.token) decode(state.token);
        else if (state.endpointId) {
          const hit = tokens.find((x) => x.endpoints.includes(state.endpointId));
          if (hit) decode(hit.token, hit);
          $('#jw-ep').value = state.endpointId;
        } else if (tokens.length) decode(tokens[0].token, tokens[0]);
      } catch (e) { OB.fail(e); }
    },
    async onData() {
      if (!root) return;
      try {
        tokens = await OB.api('/api/jwt/tokens');
        endpoints = (await OB.api('/api/endpoints')).items || [];
        renderTokens();
        replayTargets();
      } catch (e) { /* ignore */ }
    },
    unmount() { root = null; current = null; },
  });

  function setHeader(fn) {
    try {
      const h = JSON.parse($('#jw-h').value || '{}');
      fn(h);
      $('#jw-h').value = JSON.stringify(h, null, 2);
    } catch (e) { /* leave the user's text alone */ }
  }
})();
