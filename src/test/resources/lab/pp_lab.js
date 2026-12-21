// Deliberately vulnerable Node.js target for OmniBurp end-to-end QA (loopback only, no dependencies).
//
//   POST /api/profile         recursive merge of the JSON body into {}           (server-side prototype pollution)
//   GET  /api/search?a[b]=c   bracket query parser without __proto__ guard        (prototype pollution via query)
//   GET  /api/status          for-in copy of a fresh object (shows inherited properties)
//   POST /api/settings        merge that skips __proto__ / constructor / prototype (safe reference)
//   POST /__lab/reset         removes everything added to Object.prototype
//
// Responses are serialised like Express' res.json(): JSON.stringify(obj, null, app.settings['json spaces']), where the
// settings object is a plain {} — so a polluted "json spaces" changes the indentation of every response.
// Usage: node pp_lab.js [port]   — prints "READY <port>" once listening.
'use strict';
const http = require('http');

const settings = {};                       // like Express' app.settings (inherits from Object.prototype)
const baseline = new Set(Object.getOwnPropertyNames(Object.prototype));

function merge(target, source) {            // VULNERABLE: lodash.merge < 4.17.5 style
  for (const key in source) {
    const v = source[key];
    if (v && typeof v === 'object' && !Array.isArray(v)) {
      if (!target[key] || typeof target[key] !== 'object') target[key] = {};
      merge(target[key], v);
    } else {
      target[key] = v;
    }
  }
  return target;
}

function safeMerge(target, source) {
  for (const key of Object.keys(source)) {
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') continue;
    const v = source[key];
    if (v && typeof v === 'object' && !Array.isArray(v)) {
      if (!Object.prototype.hasOwnProperty.call(target, key) || typeof target[key] !== 'object') target[key] = {};
      safeMerge(target[key], v);
    } else {
      target[key] = v;
    }
  }
  return target;
}

function parseQuery(qs) {                   // VULNERABLE: qs-like nested bracket parser
  const out = {};
  for (const pair of qs.split('&')) {
    if (!pair) continue;
    const i = pair.indexOf('=');
    const rawKey = decodeURIComponent((i < 0 ? pair : pair.slice(0, i)).replace(/\+/g, ' '));
    const val = i < 0 ? '' : decodeURIComponent(pair.slice(i + 1).replace(/\+/g, ' '));
    const parts = rawKey.split(/\[|\]\[|\]/).filter((p) => p !== '');
    let cur = out;
    for (let k = 0; k < parts.length - 1; k++) {
      if (typeof cur[parts[k]] !== 'object' || cur[parts[k]] === null) cur[parts[k]] = {};
      cur = cur[parts[k]];
    }
    cur[parts[parts.length - 1]] = val;
  }
  return out;
}

function copy(o) {                          // for-in copy: inherited enumerable properties leak into responses
  const r = {};
  for (const k in o) r[k] = o[k];
  return r;
}

function send(res, status, obj) {
  const body = JSON.stringify(obj, null, settings['json spaces']);
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'X-Powered-By': 'Express', 'Content-Length': Buffer.byteLength(body) });
  res.end(body);
}

const server = http.createServer((req, res) => {
  let raw = '';
  req.on('data', (c) => { raw += c; });
  req.on('end', () => {
    const [path, qs = ''] = req.url.split('?');
    let body = null;
    if (req.method === 'POST' && raw) {
      try { body = JSON.parse(raw); } catch (e) {
        res.writeHead(400, { 'Content-Type': 'text/html; charset=utf-8', 'X-Powered-By': 'Express' });
        return res.end('<pre>SyntaxError: ' + String(e.message).replace(/</g, '&lt;') + '<br> &nbsp; &nbsp;at JSON.parse (&lt;anonymous&gt;)</pre>');
      }
    }
    if (req.method === 'POST' && path === '/api/profile') {
      const user = merge({ name: 'guest', role: 'user' }, body || {});
      return send(res, 200, { ok: true, profile: copy(user) });
    }
    if (req.method === 'POST' && path === '/api/settings') {
      const s = safeMerge({ theme: 'light' }, body || {});
      return send(res, 200, { ok: true, settings: copy(s) });
    }
    if (req.method === 'GET' && path === '/api/search') {
      const q = parseQuery(qs);
      return send(res, 200, { query: copy(q), results: [] });
    }
    if (req.method === 'GET' && path === '/api/status') {
      return send(res, 200, copy({ status: 'ok', uptime: Math.round(process.uptime()) }));
    }
    if (req.method === 'POST' && path === '/__lab/reset') {
      for (const k of Object.getOwnPropertyNames(Object.prototype)) if (!baseline.has(k)) delete Object.prototype[k];
      return send(res, 200, { reset: true });
    }
    return send(res, 404, { error: 'not found' });
  });
});

server.listen(Number(process.argv[2] || 0), '127.0.0.1', () => {
  console.log('READY ' + server.address().port);
});
