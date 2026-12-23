/* Settings: global Burp proxy routing, tool paths / install, engine defaults. Shared by every engine. */
(function () {
  'use strict';
  const OB = window.OB;
  let root = null, poll = null;

  function badge(ok, text) {
    return `<span class="badge text-bg-${ok ? 'success' : 'danger'}">${text || (ok ? OB.t('installed') : OB.t('not installed'))}</span>`;
  }

  function fill(s) {
    OB.$(root, '#st-host').value = s.proxyHost;
    OB.$(root, '#st-port').value = s.proxyPort;
    OB.$(root, '#st-enabled').checked = s.proxyEnabled;
    OB.$(root, '#st-autodetect').checked = s.autoDetectProxy;
    OB.$(root, '#st-ffuf').value = s.ffufPath || '';
    OB.$(root, '#st-nuclei').value = s.nucleiPath || '';
    OB.$(root, '#st-sstimap').value = s.sstimapPath || '';
    OB.$(root, '#st-sqlmap').value = s.sqlmapPath || '';
    OB.$(root, '#st-ysoserial').value = s.ysoserialPath || '';
    OB.$(root, '#st-java').value = s.javaPath || '';
    OB.$(root, '#st-claude').value = s.claudePath || '';
    OB.$(root, '#st-codex').value = s.codexPath || '';
    OB.$(root, '#st-python').value = s.pythonPath || '';
    OB.$(root, '#st-codeql').value = s.codeqlPath || '';
    OB.$(root, '#st-semgrep').value = s.semgrepPath || '';
    OB.$(root, '#st-semgrep-rules').value = s.semgrepConfig || '';
    OB.$(root, '#st-guide').value = s.aiGuidePath || '';
    OB.$(root, '#st-headers').value = s.programHeaders || '';
    OB.$(root, '#st-rules').value = s.programRules || '';
    OB.$(root, '#st-capture').value = s.captureMode;
    OB.$(root, '#st-threads').value = s.threads;
    OB.$(root, '#st-rate').value = s.rate;
    OB.$(root, '#st-timeout').value = s.timeoutSec;
    OB.$(root, '#st-proxyurl').textContent = s.proxyUrl || OB.t('disabled — tools connect directly');
  }

  async function tools() {
    const t = await OB.api('/api/settings/tools');
    const row = (id, name, e, hint) => `<tr><td class="fw-semibold">${name}</td><td>${badge(e.installed)}</td>
      <td class="mono small ellip" title="${OB.esc(e.path || '')}">${OB.esc(e.path || hint || '')}</td><td class="small ellip">${OB.esc(e.version || '')}</td>
      <td class="text-end">${e.installed ? '' : `<button class="btn btn-sm btn-outline-secondary" data-install="${id}">${OB.t('Install')}</button>`}</td></tr>`;
    OB.$(root, '#st-tools').innerHTML = `<table class="table table-sm" style="table-layout:fixed"><thead><tr><th style="width:90px">${OB.t('Tool')}</th><th style="width:110px">${OB.t('Status')}</th><th>${OB.t('Path')}</th><th style="width:28%">${OB.t('Version')}</th><th style="width:80px"></th></tr></thead><tbody>
      ${row('ffuf', 'ffuf', t.ffuf, 'go install github.com/ffuf/ffuf/v2@latest')}
      ${row('nuclei', 'nuclei', t.nuclei, 'go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest')}
      ${row('sstimap', 'SSTImap', t.sstimap, t.sstimap.hint || 'git clone into ~/.omniburp/tools/SSTImap')}
      ${row('sqlmap', 'sqlmap', t.sqlmap, t.sqlmap.hint || 'git clone into ~/.omniburp/tools/sqlmap')}
      ${row('codeql', 'CodeQL', t.codeql, OB.t('download from GitHub, about 420 MB'))}
      ${row('semgrep', 'Semgrep', t.semgrep, 'pip install semgrep')}
      ${row('ysoserial', 'ysoserial', t.ysoserial, t.ysoserial.hint || 'download release jar into ~/.omniburp/tools/ysoserial')}
      </tbody></table>
      <div class="small text-body-secondary">${OB.t('Runtimes:')} go ${badge(!!t.runtimes.go, t.runtimes.go ? OB.t('found') : OB.t('missing'))} · git ${badge(!!t.runtimes.git, t.runtimes.git ? OB.t('found') : OB.t('missing'))} · python ${badge(!!t.runtimes.python, t.runtimes.python ? OB.t('found') : OB.t('missing'))}
      ${t.runtimes.python ? `<span class="mono">${OB.esc(t.runtimes.python)}</span>` : ''}</div>`;
  }

  async function installs() {
    const jobs = await OB.api('/api/settings/install/jobs');
    const box = OB.$(root, '#st-installs');
    if (!jobs.length) { box.innerHTML = ''; return; }
    const full = await Promise.all(jobs.slice(0, 3).map((j) => OB.api('/api/settings/install/jobs/' + j.id)));
    box.innerHTML = full.map((j) => `<div class="mt-2"><div class="small">${OB.esc(j.label)} ${OB.jobBadge(j.status)} ${j.error ? `<span class="text-danger">${OB.esc(j.error)}</span>` : ''}</div>
      ${(j.warnings || []).map((w) => `<div class="alert alert-warning py-1 small my-1">${OB.esc(w)}</div>`).join('')}${OB.raw((j.log || []).slice(-30).join('\n'))}</div>`).join('');
    if (jobs.some((j) => j.status === 'done')) tools().catch(() => {});
  }

  async function save() {
    const n = (id) => Number(OB.$(root, id).value);
    const body = {
      proxyHost: OB.$(root, '#st-host').value.trim(), proxyPort: n('#st-port'), proxyEnabled: OB.$(root, '#st-enabled').checked,
      autoDetectProxy: OB.$(root, '#st-autodetect').checked,
      ffufPath: OB.$(root, '#st-ffuf').value.trim(), nucleiPath: OB.$(root, '#st-nuclei').value.trim(),
      sstimapPath: OB.$(root, '#st-sstimap').value.trim(), sqlmapPath: OB.$(root, '#st-sqlmap').value.trim(),
      ysoserialPath: OB.$(root, '#st-ysoserial').value.trim(), javaPath: OB.$(root, '#st-java').value.trim(), pythonPath: OB.$(root, '#st-python').value.trim(),
      claudePath: OB.$(root, '#st-claude').value.trim(), codexPath: OB.$(root, '#st-codex').value.trim(),
      codeqlPath: OB.$(root, '#st-codeql').value.trim(), semgrepPath: OB.$(root, '#st-semgrep').value.trim(), semgrepConfig: OB.$(root, '#st-semgrep-rules').value.trim(),
      aiGuidePath: OB.$(root, '#st-guide').value.trim(), programHeaders: OB.$(root, '#st-headers').value, programRules: OB.$(root, '#st-rules').value,
      captureMode: OB.$(root, '#st-capture').value,
      threads: n('#st-threads'), rate: n('#st-rate'), timeoutSec: n('#st-timeout'),
    };
    try { fill(await OB.post('/api/settings', body)); await tools(); OB.toast(OB.t('Settings saved'), 'success'); } catch (e) { OB.fail(e); }
  }

  async function detect() {
    const btn = OB.$(root, '#st-detect');
    btn.disabled = true;
    try {
      const r = await OB.post('/api/settings/detect-proxy');
      if (r.port) { fill(r.settings); OB.toast(OB.t('Burp proxy found on {h}:{p} ({s})').replace('{h}', r.host).replace('{p}', r.port).replace('{s}', r.source), 'success'); }
      else OB.toast(OB.t('No Burp proxy listener found on common ports — enter it manually.'), 'warning');
      OB.$(root, '#st-detect-result').textContent = `${OB.t('configured:')} [${(r.configured || []).join(', ')}] · ${OB.t('responding:')} [${(r.probedOk || []).join(', ')}]`;
    } catch (e) { OB.fail(e); } finally { btn.disabled = false; }
  }

  OB.register('settings', {
    title: 'Settings',
    async mount(el) {
      root = el;
      el.innerHTML = `
        <div class="ob-page-head"><div><h1>${OB.t('Settings')}</h1><div class="sub">${OB.t('Global configuration shared by ffuf, Nuclei, SSTImap and IDOR replay.')}</div></div>
          <button class="btn btn-accent" id="st-save">${OB.t('Save')}</button></div>
        <div class="row g-3">
          <div class="col-xl-6">
            <div class="card mb-3"><div class="card-header">${OB.t('Burp proxy')}</div><div class="card-body">
              <div class="row g-2">
                <div class="col-7"><div class="form-label">${OB.t('Host')}</div><input class="form-control mono" id="st-host"></div>
                <div class="col-5"><div class="form-label">${OB.t('Port')}</div><input type="number" class="form-control mono" id="st-port" min="1" max="65535"></div>
              </div>
              <div class="form-check form-switch mt-3"><input class="form-check-input" type="checkbox" id="st-enabled"><label class="form-check-label" for="st-enabled">${OB.t('Route all tool traffic through Burp')}</label></div>
              <div class="form-check form-switch"><input class="form-check-input" type="checkbox" id="st-autodetect"><label class="form-check-label" for="st-autodetect">${OB.t('Auto-detect the Burp listener on startup')}</label></div>
              <div class="d-flex gap-2 align-items-center mt-3"><button class="btn btn-sm btn-outline-secondary" id="st-detect">${OB.t('Auto-detect Burp port')}</button>
                <span class="small text-body-secondary" id="st-detect-result"></span></div>
              <div class="small mt-2">${OB.t('Effective proxy:')} <span class="mono" id="st-proxyurl"></span></div>
              <div class="alert alert-secondary small mt-3 mb-0">${OB.t("If every fuzz response is 404 / 5xx, the port here usually differs from Burp's listener (Proxy → Proxy settings). Auto-detect fixes it.")}</div>
            </div></div>
            <div class="card mb-3"><div class="card-header">${OB.t('Traffic collection')}</div><div class="card-body">
              <select class="form-select" id="st-capture">
                <option value="scope">${OB.t("Everything in Burp's target scope (recommended)")}</option>
                <option value="all">${OB.t('Everything, regardless of scope')}</option>
                <option value="api">${OB.t('API-like calls only, regardless of scope')}</option></select>
              <div class="small text-body-secondary mt-2">${OB.t('Pages, uploads, SOAP, GraphQL, streams, WebSocket messages, preflights and static files are all collected in the first two modes. While no scope is set, the first mode collects API-like calls only.')}</div>
            </div></div>
            <div class="card mb-3"><div class="card-header">${OB.t('Bug bounty program')}</div><div class="card-body">
              <label class="form-label" for="st-headers">${OB.t('Headers added to every request (one per line)')}</label>
              <textarea class="form-control form-control-sm mono" rows="2" id="st-headers" placeholder="X-Bug-Bounty: my-handle"></textarea>
              <label class="form-label mt-2" for="st-rules">${OB.t('Program rules the AI must follow')}</label>
              <textarea class="form-control form-control-sm" rows="4" id="st-rules" placeholder="${OB.t('Example: no tests against /payments, no automated account creation, at most 5 requests per second.')}"></textarea>
              <div class="small text-body-secondary mt-1">${OB.t('The rate limit below applies to all tools together.')}</div></div></div>
            <div class="card mb-3"><div class="card-header">${OB.t('Engine defaults')}</div><div class="card-body"><div class="row g-2">
              <div class="col-4"><div class="form-label">${OB.t('Threads')}</div><input type="number" class="form-control" id="st-threads" min="1" max="500"></div>
              <div class="col-4"><div class="form-label">${OB.t('Rate limit (req/s, 0 = off)')}</div><input type="number" class="form-control" id="st-rate" min="0"></div>
              <div class="col-4"><div class="form-label">${OB.t('Timeout (s)')}</div><input type="number" class="form-control" id="st-timeout" min="1"></div>
            </div></div></div>
          </div>
          <div class="col-xl-6">
            <div class="card mb-3"><div class="card-header">${OB.t('Tools')}</div><div class="card-body">
              <div id="st-tools">${OB.empty(OB.t('Checking…'))}</div>
              <div id="st-installs"></div>
            </div></div>
            <div class="card mb-3"><div class="card-header">${OB.t('Binary paths (optional — empty = auto-detect)')}</div><div class="card-body"><div class="row g-2">
              <div class="col-12"><div class="form-label">ffuf</div><input class="form-control mono" id="st-ffuf" placeholder="PATH, ~/go/bin"></div>
              <div class="col-12"><div class="form-label">nuclei</div><input class="form-control mono" id="st-nuclei" placeholder="PATH, ~/go/bin"></div>
              <div class="col-12"><div class="form-label">${OB.t('sstimap.py (file or folder)')}</div><input class="form-control mono" id="st-sstimap" placeholder="~/.omniburp/tools/SSTImap/sstimap.py"></div>
              <div class="col-12"><div class="form-label">${OB.t('sqlmap.py (file or folder)')}</div><input class="form-control mono" id="st-sqlmap" placeholder="~/.omniburp/tools/sqlmap/sqlmap.py"></div>
              <div class="col-12"><div class="form-label">${OB.t('ysoserial-all.jar (file or folder)')}</div><input class="form-control mono" id="st-ysoserial" placeholder="~/.omniburp/tools/ysoserial/ysoserial-all.jar"></div>
              <div class="col-12"><div class="form-label">${OB.t('Java launcher (for ysoserial; empty = this JVM / PATH)')}</div><input class="form-control mono" id="st-java" placeholder="java"></div>
              <div class="col-12"><div class="form-label">${OB.t('Python interpreter')}</div><input class="form-control mono" id="st-python" placeholder="python3 / python on PATH (the Windows Store stub is skipped)"></div>
              <div class="col-12"><div class="form-label">CodeQL (codeql)</div><input class="form-control mono" id="st-codeql" placeholder="~/.omniburp/tools/codeql, PATH"></div>
              <div class="col-sm-7"><div class="form-label">Semgrep / Opengrep</div><input class="form-control mono" id="st-semgrep" placeholder="PATH"></div>
              <div class="col-sm-5"><div class="form-label">${OB.t('Semgrep rules')}</div><input class="form-control mono" id="st-semgrep-rules" placeholder="p/default"></div>
              <div class="col-12"><div class="form-label">${OB.t('Audit guide for the AI (SKILL.md, text file or folder)')}</div><input class="form-control mono" id="st-guide" placeholder="~/.claude/skills/my-audit/SKILL.md"></div>
              <div class="col-12"><div class="form-label">Claude Code (claude)</div><input class="form-control mono" id="st-claude" placeholder="PATH, ~/.local/bin, editor extensions, Claude desktop"></div>
              <div class="col-12"><div class="form-label">GPT Codex (codex)</div><input class="form-control mono" id="st-codex" placeholder="PATH, ~/.codex, editor extensions"></div>
            </div></div></div>
          </div>
        </div>`;
      OB.$(el, '#st-save').addEventListener('click', save);
      OB.$(el, '#st-detect').addEventListener('click', detect);
      OB.$(el, '#st-tools').addEventListener('click', async (ev) => {
        const b = ev.target.closest('[data-install]');
        if (!b) return;
        b.disabled = true;
        try { await OB.post('/api/settings/install/' + b.dataset.install); OB.toast(OB.t('Install started'), 'info'); installs(); } catch (e) { OB.fail(e); b.disabled = false; }
      });
      try { fill(await OB.api('/api/settings')); await tools(); } catch (e) { OB.fail(e); }
      poll = OB.poller(installs, 2500);
    },
    unmount() { if (poll) poll.stop(); root = null; },
  });
})();
