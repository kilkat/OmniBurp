/* Export: OpenAPI 3.0 YAML / JSON for everything, a host, or a hand-picked set of endpoints. */
(function () {
  'use strict';
  const OB = window.OB;
  let root = null, picker = null;

  function url(fmt, params) {
    const q = new URLSearchParams(params);
    q.set('download', '1');
    return OB.withToken(`/api/openapi.${fmt}?${q.toString()}`);
  }

  async function preview(params) {
    const q = new URLSearchParams(params);
    const r = await fetch(`/api/openapi.yaml?${q.toString()}`, { headers: { 'X-OmniBurp-Token': OB.token() } });
    const text = await r.text();
    const lines = text.split('\n');
    OB.$(root, '#ex-preview').textContent = lines.slice(0, 400).join('\n') + (lines.length > 400 ? `\n… (${lines.length - 400} more lines)` : '');
    OB.$(root, '#ex-lines').textContent = OB.t('{n} lines').replace('{n}', lines.length);
    root._last = text;
  }

  function scope() {
    const mode = OB.$(root, 'input[name="ex-scope"]:checked').value;
    const p = {};
    if (mode === 'host') p.host = OB.$(root, '#ex-host').value;
    if (mode === 'pick') p.ids = picker.selected().join(',');
    const title = OB.$(root, '#ex-title').value.trim();
    if (title) p.title = title;
    return p;
  }

  function sync() {
    const mode = OB.$(root, 'input[name="ex-scope"]:checked').value;
    OB.$(root, '#ex-host').disabled = mode !== 'host';
    OB.$(root, '#ex-pick-wrap').hidden = mode !== 'pick';
    preview(scope()).catch(OB.fail);
  }

  OB.register('export', {
    title: 'Export',
    async mount(el) {
      root = el;
      el.innerHTML = `
        <div class="ob-page-head"><div><h1>${OB.t('Export')}</h1><div class="sub">${OB.t('OpenAPI 3.0 generated from collected traffic — import into Swagger UI, Postman, Burp or other scanners.')}</div></div></div>
        <div class="row g-3">
          <div class="col-xl-5">
            <div class="card mb-3"><div class="card-header">${OB.t('Scope')}</div><div class="card-body">
              <div class="form-check"><input class="form-check-input" type="radio" name="ex-scope" id="ex-s1" value="all" checked><label class="form-check-label" for="ex-s1">${OB.t('All collected endpoints')}</label></div>
              <div class="form-check d-flex align-items-center gap-2"><input class="form-check-input" type="radio" name="ex-scope" id="ex-s2" value="host"><label class="form-check-label" for="ex-s2">${OB.t('Single host')}</label>
                <select class="form-select form-select-sm" style="max-width:260px" id="ex-host" disabled></select></div>
              <div class="form-check"><input class="form-check-input" type="radio" name="ex-scope" id="ex-s3" value="pick"><label class="form-check-label" for="ex-s3">${OB.t('Selected endpoints')}</label></div>
              <div id="ex-pick-wrap" class="mt-2" hidden></div>
              <div class="form-label mt-3">${OB.t('Document title')}</div><input class="form-control" id="ex-title" placeholder="OmniBurp collected API">
            </div></div>
            <div class="card"><div class="card-header">${OB.t('Download')}</div><div class="card-body d-flex gap-3 flex-wrap">
              <a class="btn btn-accent" id="ex-yaml" href="#">${OB.t('Download YAML')}</a>
              <a class="btn btn-outline-secondary" id="ex-json" href="#">${OB.t('Download JSON')}</a>
              <button class="btn btn-outline-secondary" id="ex-copy">${OB.t('Copy YAML')}</button>
            </div></div>
          </div>
          <div class="col-xl-7"><div class="card"><div class="card-header d-flex justify-content-between">${OB.t('Preview (YAML)')}<span class="small text-body-secondary" id="ex-lines"></span></div>
            <div class="card-body p-2"><pre class="raw tall" id="ex-preview"></pre></div></div></div>
        </div>`;
      picker = OB.picker(OB.$(el, '#ex-pick-wrap'), { onChange: () => preview(scope()).catch(OB.fail) });
      OB.$$(el, 'input[name="ex-scope"]').forEach((r) => r.addEventListener('change', sync));
      OB.$(el, '#ex-host').addEventListener('change', sync);
      OB.$(el, '#ex-title').addEventListener('change', sync);
      const dl = (fmt) => (ev) => { ev.preventDefault(); window.open(url(fmt, scope()), '_blank'); };
      OB.$(el, '#ex-yaml').addEventListener('click', dl('yaml'));
      OB.$(el, '#ex-json').addEventListener('click', dl('json'));
      OB.$(el, '#ex-copy').addEventListener('click', async () => {
        try { await navigator.clipboard.writeText(root._last || ''); OB.toast(OB.t('YAML copied'), 'success'); } catch (e) { OB.fail(e); }
      });
      try {
        const eps = (await OB.api('/api/endpoints')).items;
        picker.setItems(eps);
        OB.$(el, '#ex-host').innerHTML = Array.from(new Set(eps.map((e) => e.host))).sort().map((h) => `<option>${OB.esc(h)}</option>`).join('');
        await preview({});
      } catch (e) { OB.fail(e); }
    },
    unmount() { root = null; },
  });
})();
