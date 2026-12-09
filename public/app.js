// Webhook Debugger UI. All untrusted data is rendered with textContent / createElement only.
const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];

function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (v == null) continue;
    if (k === 'class') node.className = v;
    else if (k === 'text') node.textContent = v;
    else if (k.startsWith('data-') || k.startsWith('aria-') || k === 'role') node.setAttribute(k, v);
    else node[k] = v;
  }
  for (const c of children) if (c != null) node.append(c);
  return node;
}

const SENSITIVE = new Set(['authorization', 'proxy-authorization', 'cookie', 'set-cookie', 'x-api-key', 'x-auth-token', 'x-access-token']);

const state = {
  health: null,
  endpoints: [],
  ep: null,
  requests: [],
  selected: null, // detail of selected request
  es: null,
  reveal: false,
  catalog: null,
  lastSchemaId: null,
  detail: false, // phones: show the inspector instead of the request list
};

// Phones show the request list and the inspector one at a time (see .split.is-detail in styles.css).
const phoneQuery = matchMedia('(max-width: 640px)');
const reduceMotion = matchMedia('(prefers-reduced-motion: reduce)');
function scrollToOnPhone(node) {
  if (phoneQuery.matches && node) node.scrollIntoView({ block: 'start', behavior: reduceMotion.matches ? 'auto' : 'smooth' });
}

// ---------- helpers ----------
async function api(path, opts = {}) {
  const init = { ...opts, headers: { ...(opts.body ? { 'Content-Type': 'application/json' } : {}), ...(opts.headers || {}) } };
  if (opts.body && typeof opts.body !== 'string') init.body = JSON.stringify(opts.body);
  delete init.onResponse;
  const res = await fetch(path, init);
  if (opts.onResponse) opts.onResponse(res);
  if (res.status === 204) return null;
  const type = res.headers.get('content-type') || '';
  const data = type.includes('application/json') ? await res.json().catch(() => ({})) : await res.text();
  if (!res.ok) {
    const err = new Error((data && data.error) || `Request failed (HTTP ${res.status}).`);
    err.status = res.status;
    err.code = data && data.code;
    throw err;
  }
  return data;
}

let toastTimer;
function toast(msg) {
  const t = $('#toast');
  t.textContent = msg;
  t.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => (t.hidden = true), 2800);
}

async function copyText(text, label = 'Copied') {
  try {
    await navigator.clipboard.writeText(text);
    toast(label);
  } catch {
    toast('Copy failed (clipboard unavailable)');
  }
}

function download(name, text, type = 'application/json') {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = el('a', { href: url, download: name });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function fmtBytes(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(2)} MB`;
}
const fmtTime = (iso) => new Date(iso).toLocaleTimeString();
const hookUrl = (id) => `${location.origin}/hook/${id}`;
const shq = (s) => `'${String(s).replace(/'/g, `'\\''`)}'`;

// ---------- JSON pretty printer (DOM-based, no innerHTML) ----------
function span(cls, text) {
  return el('span', { class: cls, text });
}
function jsonInto(frag, value, indent) {
  const pad = '  '.repeat(indent);
  if (value === null) frag.append(span('j-null', 'null'));
  else if (Array.isArray(value)) {
    if (!value.length) return frag.append('[]');
    frag.append('[\n');
    value.forEach((v, i) => {
      frag.append(pad + '  ');
      jsonInto(frag, v, indent + 1);
      frag.append(i < value.length - 1 ? ',\n' : '\n');
    });
    frag.append(pad + ']');
  } else if (typeof value === 'object') {
    const keys = Object.keys(value);
    if (!keys.length) return frag.append('{}');
    frag.append('{\n');
    keys.forEach((k, i) => {
      frag.append(pad + '  ', span('j-key', JSON.stringify(k)), ': ');
      jsonInto(frag, value[k], indent + 1);
      frag.append(i < keys.length - 1 ? ',\n' : '\n');
    });
    frag.append(pad + '}');
  } else if (typeof value === 'string') frag.append(span('j-str', JSON.stringify(value)));
  else if (typeof value === 'number') frag.append(span('j-num', String(value)));
  else if (typeof value === 'boolean') frag.append(span('j-bool', String(value)));
  else frag.append(String(value));
}
function renderBody(pre, text, { binary = false, base64 = '', size = 0 } = {}) {
  if (binary) {
    pre.textContent = `[binary body, ${fmtBytes(size)}]\nbase64:\n${base64}`;
    return;
  }
  if (!text) {
    pre.replaceChildren(el('span', { class: 'j-null', text: '(empty body)' }));
    return;
  }
  try {
    const parsed = JSON.parse(text);
    if (text.length > 200_000) {
      pre.textContent = JSON.stringify(parsed, null, 2);
      return;
    }
    const frag = document.createDocumentFragment();
    jsonInto(frag, parsed, 0);
    pre.replaceChildren(frag);
  } catch {
    // Show form bodies decoded for readability, otherwise raw text.
    if (/^[^=&\s]+=[^&]*(&[^=&\s]+=[^&]*)*$/.test(text.trim()) && text.length < 100_000) {
      const lines = [];
      for (const [k, v] of new URLSearchParams(text)) lines.push(`${k} = ${v}`);
      pre.textContent = `(form-urlencoded, decoded)\n${lines.join('\n')}`;
    } else pre.textContent = text;
  }
}

// ---------- theme ----------
function currentTheme() {
  return document.documentElement.getAttribute('data-theme') === 'light' ? 'light' : 'dark';
}
function syncThemeButton() {
  const light = currentTheme() === 'light';
  $('#theme-toggle').setAttribute('aria-label', light ? 'Switch to dark theme' : 'Switch to light theme');
}
$('#theme-toggle').addEventListener('click', () => {
  const next = currentTheme() === 'light' ? 'dark' : 'light';
  document.documentElement.setAttribute('data-theme', next);
  try { localStorage.setItem('theme', next); } catch { /* ignore */ }
  syncThemeButton();
});
syncThemeButton();

// ---------- tabs (keyboard accessible) ----------
function setupTabs(tabs, onSelect) {
  const select = (tab, focus = false) => {
    for (const t of tabs) {
      const on = t === tab;
      t.setAttribute('aria-selected', String(on));
      t.tabIndex = on ? 0 : -1;
    }
    onSelect(tab);
    if (focus) tab.focus();
  };
  for (const t of tabs) {
    t.addEventListener('click', () => select(t));
    t.addEventListener('keydown', (e) => {
      const i = tabs.indexOf(t);
      const map = { ArrowRight: (i + 1) % tabs.length, ArrowLeft: (i - 1 + tabs.length) % tabs.length, Home: 0, End: tabs.length - 1 };
      if (e.key in map) {
        e.preventDefault();
        select(tabs[map[e.key]], true);
      }
    });
  }
  return select;
}
const selectMainTab = setupTabs($$('.tabs .tab'), (tab) => {
  for (const t of $$('.tabs .tab')) document.getElementById(t.getAttribute('aria-controls')).hidden = t !== tab;
});
const selectSubTab = setupTabs($$('.subtab'), (tab) => {
  for (const p of $$('.subpanel')) p.hidden = p.dataset.panel !== tab.dataset.sub;
  if (tab.dataset.sub === 'export') loadCurl();
});

// ---------- health / catalog ----------
async function loadHealth() {
  try {
    state.health = await api('/api/health');
    const pill = $('#ai-pill');
    pill.textContent = state.health.available ? 'Ready' : 'AI unavailable (templates only)';
    pill.style.display = state.health.available ? 'none' : '';
    pill.className = 'pill ' + (state.health.available ? 'ok' : 'warn');
    $('#local-pill').hidden = true;
    $('#local-pill').className = 'pill warn';
    const l = state.health.limits;
    $('#limits-note').textContent = `Private to this browser. Up to ${l.maxEndpoints} endpoints · ${l.maxRequestsPerEndpoint} requests each · ${fmtBytes(l.maxBodyBytes)} body cap · deleted after ${l.ttlHours}h idle. Stored in memory, lost on restart.`;
    for (const s of $$('.ttl-hours')) s.textContent = String(l.ttlHours);
    if (state.health.available && state.health.captcha?.enabled) initCaptcha(state.health.captcha.siteKey);
    if (!state.health.available) {
      const ai = $('#m-mode option[value="ai"]');
      ai.disabled = true;
      ai.textContent = 'AI (unavailable)';
      $('#m-mode').value = 'template';
    }
  } catch {
    $('#ai-pill').textContent = 'Server offline';
    $('#ai-pill').className = 'pill err';
  }
}

async function loadCatalog() {
  state.catalog = await api('/api/mock/catalog');
  const sel = $('#m-template');
  const groups = new Map();
  for (const t of state.catalog.templates) {
    if (!groups.has(t.provider)) groups.set(t.provider, el('optgroup', { label: t.provider }));
    groups.get(t.provider).append(el('option', { value: t.id, text: `${t.provider} — ${t.event}` }));
  }
  sel.replaceChildren(...groups.values());
  $('#m-scenario').replaceChildren(...state.catalog.scenarios.map((s) => el('option', { value: s.id, text: s.id.replace(/_/g, ' ') })));
  updateScenarioDesc();
}
function updateScenarioDesc() {
  const s = state.catalog?.scenarios.find((x) => x.id === $('#m-scenario').value);
  $('#m-scenario-desc').textContent = s ? s.description : '';
}
$('#m-scenario').addEventListener('change', updateScenarioDesc);

async function loadSchemas() {
  const list = await api('/api/schemas');
  $('#schema-select').append(...list.map((s) => el('option', { value: s.id, text: s.label })));
}

// ---------- endpoints ----------
async function refreshEndpoints() {
  state.endpoints = await api('/api/endpoints');
  const list = $('#ep-list');
  list.replaceChildren(
    ...state.endpoints.map((ep) =>
      el(
        'li',
        {},
        el(
          'button',
          { class: 'ep-item', type: 'button', 'aria-current': String(state.ep?.id === ep.id), onclick: () => selectEndpoint(ep.id, true) },
          el('span', { class: 'name', text: ep.name }),
          el('span', { class: 'sub', text: `${ep.id.slice(0, 8)}… · ${ep.requestCount} req` }),
        ),
      ),
    ),
  );
  $('#ep-empty').hidden = state.endpoints.length > 0;

  // mock selects
  const target = $('#m-target-ep');
  const prevTarget = target.value;
  target.replaceChildren(...state.endpoints.map((ep) => el('option', { value: ep.id, text: ep.name })));
  if (state.endpoints.some((e) => e.id === prevTarget)) target.value = prevTarget;
  else if (state.ep) target.value = state.ep.id;
  const sign = $('#m-sign');
  const prevSign = sign.value;
  sign.replaceChildren(
    el('option', { value: '', text: "Don't sign" }),
    ...state.endpoints
      .filter((ep) => ep.verify.type !== 'none' && ep.verify.hasSecret)
      .map((ep) => el('option', { value: ep.id, text: `${ep.name} (${ep.verify.type})` })),
  );
  if ([...sign.options].some((o) => o.value === prevSign)) sign.value = prevSign;
}

$('#create-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    const name = $('#ep-name').value.trim();
    const ep = await api('/api/endpoints', { method: 'POST', body: name ? { name } : {} });
    $('#ep-name').value = '';
    await refreshEndpoints();
    await selectEndpoint(ep.id);
    toast('Endpoint created');
  } catch (err) {
    toast(err.message);
  }
});

function connectStream(id) {
  if (state.es) state.es.close();
  const pill = $('#live-pill');
  pill.textContent = 'Connecting…';
  pill.className = 'pill';
  const es = new EventSource(`/api/endpoints/${encodeURIComponent(id)}/stream`);
  state.es = es;
  es.addEventListener('hello', () => {
    pill.textContent = 'Live';
    pill.className = 'pill ok';
  });
  es.addEventListener('request', (ev) => {
    try {
      const s = JSON.parse(ev.data);
      state.requests.unshift(s);
      if (state.requests.length > (state.health?.limits.maxRequestsPerEndpoint || 100)) state.requests.pop();
      renderFeed(s.id);
    } catch { /* ignore */ }
  });
  es.addEventListener('cleared', () => {
    state.requests = [];
    state.selected = null;
    renderFeed();
    renderInspector();
  });
  es.addEventListener('gone', async (ev) => {
    es.close();
    let reason = 'deleted';
    try { reason = JSON.parse(ev.data).reason; } catch { /* ignore */ }
    toast(`Endpoint ${reason}`);
    state.ep = null;
    showWorkspace(false);
    await refreshEndpoints();
  });
  es.onerror = () => {
    pill.textContent = 'Reconnecting…';
    pill.className = 'pill warn';
  };
}

function showWorkspace(on) {
  $('#workspace').hidden = !on;
  $('#welcome').hidden = on;
}

async function selectEndpoint(id, fromUser = false) {
  try {
    const data = await api(`/api/endpoints/${encodeURIComponent(id)}`);
    const { requests, ...ep } = data;
    state.ep = ep;
    state.requests = requests;
    state.selected = null;
    try { localStorage.setItem('lastEndpoint', id); } catch { /* ignore */ }
    showWorkspace(true);
    renderWorkspaceHeader();
    fillSettings();
    renderFeed();
    renderInspector();
    connectStream(id);
    $('#m-target-ep').value = id;
    for (const b of $$('.ep-item')) b.setAttribute('aria-current', 'false');
    await refreshEndpoints();
    if (fromUser) scrollToOnPhone($('#workspace'));
  } catch (err) {
    toast(err.message);
    try { localStorage.removeItem('lastEndpoint'); } catch { /* ignore */ }
    showWorkspace(false);
  }
}

function renderWorkspaceHeader() {
  const ep = state.ep;
  $('#ws-title').textContent = ep.name;
  $('#hook-url').textContent = hookUrl(ep.id);
  $('#ws-meta').textContent = `Created ${new Date(ep.createdAt).toLocaleString()} · expires ${new Date(ep.expiresAt).toLocaleString()} if idle · any method and sub-path are accepted`;
  $('#try-curl').textContent = `curl -X POST ${shq(hookUrl(ep.id) + '/orders?debug=1')} \\\n  -H 'Content-Type: application/json' \\\n  -d '{"hello":"world"}'`;
}

$('#copy-url').addEventListener('click', () => state.ep && copyText(hookUrl(state.ep.id), 'Hook URL copied'));
$('#clear-btn').addEventListener('click', async () => {
  if (!state.ep || !confirm('Clear all captured requests for this endpoint?')) return;
  try { await api(`/api/endpoints/${state.ep.id}/requests`, { method: 'DELETE' }); } catch (err) { toast(err.message); }
});
$('#delete-btn').addEventListener('click', async () => {
  if (!state.ep || !confirm('Delete this endpoint and all of its captured requests?')) return;
  try {
    await api(`/api/endpoints/${state.ep.id}`, { method: 'DELETE' });
    if (state.es) state.es.close();
    state.ep = null;
    showWorkspace(false);
    await refreshEndpoints();
  } catch (err) {
    toast(err.message);
  }
});
$('#export-json').addEventListener('click', () => {
  if (!state.ep) return;
  const a = el('a', { href: `/api/endpoints/${state.ep.id}/export?redact=${state.reveal ? '0' : '1'}`, download: '' });
  document.body.append(a);
  a.click();
  a.remove();
});

// ---------- feed ----------
function renderFeed(newId) {
  $('#req-count').textContent = String(state.requests.length);
  $('#feed-empty').hidden = state.requests.length > 0;
  $('#feed').replaceChildren(
    ...state.requests.map((r) => {
      const sig = r.signature !== 'off' ? el('span', { class: `badge ${r.signature} rx-tag ${r.signature === 'valid' ? 'rx-tag-ok' : 'rx-tag-danger'}`, text: r.signature === 'valid' ? 'sig valid' : 'sig invalid' }) : null;
      return el(
        'li',
        {},
        el(
          'button',
          {
            type: 'button',
            class: 'feed-item' + (r.id === newId ? ' new' : ''),
            'aria-current': String(state.selected?.id === r.id),
            onclick: () => selectRequest(r.id),
          },
          el('span', { class: `method ${r.method}`, text: r.method }),
          el('span', { class: 'path', text: r.path + (r.rawQuery ? '?' + r.rawQuery : '') }),
          el('span', { class: 'time', text: fmtTime(r.timestamp) }),
          el(
            'span',
            { class: 'meta' },
            el('span', { text: `#${r.seq}` }),
            el('span', { text: fmtBytes(r.bodySize) + (r.truncated ? ' (truncated)' : '') }),
            el('span', { text: r.source === 'simulator' ? 'simulator' : r.ip }),
            sig,
          ),
        ),
      );
    }),
  );
}

async function selectRequest(rid, openDetail = true) {
  if (!state.ep) return;
  try {
    state.selected = await api(`/api/endpoints/${state.ep.id}/requests/${rid}`);
    for (const b of $$('.feed-item')) b.setAttribute('aria-current', 'false');
    if (openDetail) state.detail = true;
    renderFeed();
    renderInspector();
    if (openDetail) scrollToOnPhone($('#inspector'));
  } catch (err) {
    toast(err.message);
  }
}

// ---------- inspector ----------
function headerValue(k, v) {
  if (!state.reveal && SENSITIVE.has(k.toLowerCase())) return el('span', { class: 'redacted', text: '(hidden)' });
  return v;
}
function displayHeaders(headers) {
  return headers.map(([k, v]) => [k, !state.reveal && SENSITIVE.has(k.toLowerCase()) ? '[REDACTED]' : v]);
}

function renderInspector() {
  const r = state.selected;
  if (!r) state.detail = false;
  $('.split').classList.toggle('is-detail', Boolean(r) && state.detail);
  $('#insp-empty').hidden = Boolean(r);
  $('#insp').hidden = !r;
  if (!r) return;
  $('#insp-method').textContent = r.method;
  $('#insp-method').className = `method ${r.method}`;
  $('#insp-path').textContent = r.path + (r.rawQuery ? '?' + r.rawQuery : '');
  $('#insp-meta').textContent = `#${r.seq} · ${new Date(r.timestamp).toLocaleString()} · from ${r.ip} · ${fmtBytes(r.bodySize)}${r.truncated ? ' (truncated to cap)' : ''}${r.contentType ? ' · ' + r.contentType : ''}`;

  renderBody($('#body-pretty'), r.body, { binary: r.binary, base64: r.bodyBase64, size: r.bodySize });

  $('#headers-body').replaceChildren(...r.headers.map(([k, v]) => el('tr', {}, el('td', { text: k }), el('td', {}, headerValue(k, v)))));
  const qEntries = Object.entries(r.query || {});
  $('#query-body').replaceChildren(
    ...(qEntries.length
      ? qEntries.map(([k, v]) => el('tr', {}, el('td', { text: k }), el('td', { text: Array.isArray(v) ? v.join(', ') : v })))
      : [el('tr', {}, el('td', { text: '(none)', colSpan: 2 }))]),
  );
  const rawHeaders = displayHeaders(r.headers).map(([k, v]) => `${k}: ${v}`).join('\n');
  $('#raw-view').textContent = `${r.method} ${r.path}${r.rawQuery ? '?' + r.rawQuery : ''} HTTP/1.1\n${rawHeaders}\n\n${r.binary ? `[binary body, ${fmtBytes(r.bodySize)}]` : r.body}`;
  renderSignature(r.signature);
  $('#schema-result').replaceChildren();
  $('#replay-result').replaceChildren();
  if (!$('[data-panel="export"]').hidden) loadCurl();
}

function resultBox(ok, title, lines = []) {
  return el('div', { class: `result ${ok ? 'ok' : 'bad'}` }, el('div', { class: 'title', text: title }), lines.length ? el('ul', {}, ...lines.map((l) => el('li', {}, l))) : null);
}

function renderSignature(sig) {
  const box = $('#verify-result');
  if (!sig || sig.status === 'off') {
    box.replaceChildren(el('div', { class: 'result', text: sig?.reason || 'Signature verification is off for this endpoint.' }));
    return;
  }
  const lines = [sig.reason];
  if (sig.scheme) lines.push(`Scheme: ${sig.scheme}`);
  if (sig.timestamp) lines.push(`Signed at: ${new Date(sig.timestamp * 1000).toLocaleString()} (age ${sig.ageSeconds}s)`);
  box.replaceChildren(resultBox(sig.status === 'valid', sig.status === 'valid' ? 'Signature valid' : 'Signature invalid', lines));
}

$('#reverify').addEventListener('click', () => state.selected && selectRequest(state.selected.id));
$('#insp-back').addEventListener('click', () => {
  state.detail = false;
  $('.split').classList.toggle('is-detail', false);
  const current = $('.feed-item[aria-current="true"]') || $('.feed-item');
  if (current) {
    current.scrollIntoView({ block: 'center' });
    current.focus({ preventScroll: true });
  }
});
$('[data-copy-body]').addEventListener('click', () => state.selected && copyText(state.selected.binary ? state.selected.bodyBase64 : state.selected.body, 'Body copied'));
$('#reveal').addEventListener('change', (e) => {
  state.reveal = e.target.checked;
  renderInspector();
});

// schema validation
$('#schema-select').addEventListener('change', async () => {
  const id = $('#schema-select').value;
  const ta = $('#schema-text');
  if (id === 'custom') {
    ta.readOnly = false;
    return;
  }
  try {
    const schema = await api(`/api/schemas/${encodeURIComponent(id)}`);
    ta.value = JSON.stringify(schema, null, 2);
    ta.readOnly = true;
  } catch (err) {
    toast(err.message);
  }
});
$('#schema-load').textContent = 'Edit as custom';
$('#schema-load').addEventListener('click', () => {
  $('#schema-select').value = 'custom';
  $('#schema-text').readOnly = false;
  $('#schema-text').focus();
});

function renderValidation(target, res) {
  if (res.parseError) return target.replaceChildren(resultBox(false, 'Not JSON', [res.parseError]));
  if (res.valid) return target.replaceChildren(resultBox(true, 'Valid against schema'));
  target.replaceChildren(
    resultBox(
      false,
      `${res.errors.length} schema error${res.errors.length === 1 ? '' : 's'}`,
      res.errors.map((e) => {
        const frag = document.createDocumentFragment();
        frag.append(el('code', { text: e.path }), ` ${e.message}`);
        if (e.params && Object.keys(e.params).length) frag.append(el('span', { class: 'muted', text: ` ${JSON.stringify(e.params)}` }));
        return frag;
      }),
    ),
  );
}

$('#schema-run').addEventListener('click', async () => {
  if (!state.selected || !state.ep) return;
  const id = $('#schema-select').value;
  const body = { endpointId: state.ep.id, requestId: state.selected.id };
  if (id === 'custom') {
    const text = $('#schema-text').value.trim();
    if (!text) return toast('Paste a JSON Schema first');
    body.schema = text;
  } else body.builtinId = id;
  try {
    renderValidation($('#schema-result'), await api('/api/validate', { method: 'POST', body }));
  } catch (err) {
    $('#schema-result').replaceChildren(resultBox(false, 'Validation error', [err.message]));
  }
});

// replay
function renderHttpResult(target, r) {
  const ok = r.status >= 200 && r.status < 300;
  const head = el(
    'div',
    { class: `result ${ok ? 'ok' : 'bad'}` },
    el(
      'div',
      { class: 'title' },
      el('span', { class: `rx-tag status-tag ${ok ? 'rx-tag-ok' : r.status >= 500 ? 'rx-tag-danger' : r.status >= 400 ? 'rx-tag-warn' : ''}`, text: `HTTP ${r.status}` }),
      ` ${r.statusText || ''}`,
    ),
    el('div', { class: 'muted small', text: `${r.durationMs} ms${r.resolvedIp ? ` · ${r.resolvedIp}` : ''}${r.bytes != null ? ` · ${fmtBytes(r.bytes)}` : ''}${r.bodyTruncated ? ' · response truncated' : ''}${r.redirectNotFollowed ? ' · redirect not followed' : ''}` }),
  );
  const table = el(
    'div',
    { class: 'table-wrap' },
    el('table', { class: 'kv' }, el('tbody', {}, ...(r.headers || []).map(([k, v]) => el('tr', {}, el('td', { text: k }), el('td', { text: v }))))),
  );
  const pre = el('pre', { class: 'code' });
  renderBody(pre, r.body || '');
  const parts = [head];
  if (r.warning) parts.push(el('p', { class: 'small err-text', text: r.warning }));
  if (r.headers?.length) parts.push(table);
  parts.push(pre);
  target.replaceChildren(el('div', { class: 'send-result' }, ...parts));
}

$('#replay-btn').addEventListener('click', async () => {
  if (!state.selected) return;
  const url = $('#replay-url').value.trim();
  if (!/^https?:\/\//i.test(url)) return toast('Enter an http(s) target URL');
  const btn = $('#replay-btn');
  btn.disabled = true;
  btn.textContent = 'Replaying…';
  try {
    const r = await api(`/api/endpoints/${state.ep.id}/requests/${state.selected.id}/replay`, { method: 'POST', body: { url } });
    renderHttpResult($('#replay-result'), r);
  } catch (err) {
    $('#replay-result').replaceChildren(resultBox(false, 'Replay failed', [err.message]));
  } finally {
    btn.disabled = false;
    btn.textContent = 'Replay';
  }
});

// cURL export
async function loadCurl() {
  if (!state.selected || !state.ep) return;
  const params = new URLSearchParams({ redact: state.reveal ? '0' : '1' });
  const t = $('#curl-target').value.trim();
  if (t) params.set('target', t);
  try {
    $('#curl-out').textContent = await api(`/api/endpoints/${state.ep.id}/requests/${state.selected.id}/curl?${params}`);
  } catch (err) {
    $('#curl-out').textContent = `# ${err.message}`;
  }
}
$('#curl-refresh').addEventListener('click', loadCurl);
$('#curl-copy').addEventListener('click', () => copyText($('#curl-out').textContent, 'cURL command copied'));
$('#req-json').addEventListener('click', () => {
  const r = state.selected;
  if (!r) return;
  const out = { ...r, headers: displayHeaders(r.headers), redacted: !state.reveal };
  download(`request-${r.seq}-${r.id.slice(0, 8)}.json`, JSON.stringify(out, null, 2));
});

// ---------- settings: response ----------
function fillSettings() {
  const ep = state.ep;
  $('#resp-status').value = ep.response.status;
  $('#resp-delay').value = ep.response.delayMs;
  $('#resp-headers').value = Object.entries(ep.response.headers).map(([k, v]) => `${k}: ${v}`).join('\n');
  $('#resp-body').value = ep.response.body;
  const v = ep.verify;
  $('#v-type').value = v.type;
  $('#v-tolerance').value = v.toleranceSec;
  $('#v-header').value = v.header;
  $('#v-algo').value = v.algorithm;
  $('#v-enc').value = v.encoding;
  $('#v-prefix').value = v.prefix;
  $('#v-secret').value = '';
  $('#v-secret-state').textContent = v.hasSecret ? 'A secret is set (hidden). Leave blank to keep it.' : 'No secret set.';
  $('#resp-msg').textContent = '';
  $('#verify-msg').textContent = '';
  toggleVerifyFields();
}

$('#response-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const msg = $('#resp-msg');
  const headers = {};
  for (const line of $('#resp-headers').value.split('\n')) {
    if (!line.trim()) continue;
    const i = line.indexOf(':');
    if (i < 1) {
      msg.textContent = `Invalid header line: "${line.slice(0, 40)}"`;
      msg.className = 'small err-text';
      return;
    }
    headers[line.slice(0, i).trim()] = line.slice(i + 1).trim();
  }
  try {
    const ep = await api(`/api/endpoints/${state.ep.id}/response`, {
      method: 'PUT',
      body: { status: Number($('#resp-status').value), delayMs: Number($('#resp-delay').value) || 0, headers, body: $('#resp-body').value },
    });
    state.ep = ep;
    msg.textContent = 'Saved';
    msg.className = 'small ok-text';
  } catch (err) {
    msg.textContent = err.message;
    msg.className = 'small err-text';
  }
});

// ---------- settings: verification ----------
function toggleVerifyFields() {
  const t = $('#v-type').value;
  $('#v-stripe').hidden = t !== 'stripe';
  $('#v-generic').hidden = t !== 'generic';
}
$('#v-type').addEventListener('change', toggleVerifyFields);
$('#v-preset').addEventListener('change', () => {
  const p = $('#v-preset').value;
  if (p === 'shopify') setGeneric('X-Shopify-Hmac-Sha256', 'sha256', 'base64', '');
  if (p === 'sha256hex') setGeneric('X-Signature', 'sha256', 'hex', 'sha256=');
});
function setGeneric(header, algo, enc, prefix) {
  $('#v-header').value = header;
  $('#v-algo').value = algo;
  $('#v-enc').value = enc;
  $('#v-prefix').value = prefix;
}

async function saveVerify(clearSecret = false) {
  const msg = $('#verify-msg');
  const body = {
    type: $('#v-type').value,
    toleranceSec: Number($('#v-tolerance').value) || 0,
    header: $('#v-header').value.trim() || 'x-signature',
    algorithm: $('#v-algo').value,
    encoding: $('#v-enc').value,
    prefix: $('#v-prefix').value,
  };
  const secret = $('#v-secret').value;
  if (clearSecret) body.secret = '';
  else if (secret) body.secret = secret;
  try {
    state.ep = await api(`/api/endpoints/${state.ep.id}/verify`, { method: 'PUT', body });
    fillSettings();
    msg.textContent = clearSecret ? 'Secret cleared' : 'Saved';
    msg.className = 'small ok-text';
    await refreshEndpoints();
    if (state.selected) selectRequest(state.selected.id, false);
  } catch (err) {
    msg.textContent = err.message;
    msg.className = 'small err-text';
  }
}
$('#verify-form').addEventListener('submit', (e) => {
  e.preventDefault();
  saveVerify(false);
});
$('#v-clear').addEventListener('click', () => saveVerify(true));

// ---------- access key ----------
$('#key-show').addEventListener('click', async () => {
  const box = $('#key-box');
  if (!box.hidden) {
    box.hidden = true;
    $('#key-value').textContent = '';
    $('#key-show').textContent = 'Show my key';
    return;
  }
  try {
    const { key } = await api('/api/session/key', { method: 'POST', body: {} });
    $('#key-value').textContent = key;
    box.hidden = false;
    $('#key-show').textContent = 'Hide key';
  } catch (err) {
    keyMsg(err.message, false);
  }
});
$('#key-copy').addEventListener('click', () => copyText($('#key-value').textContent, 'Access key copied'));
function keyMsg(text, ok) {
  const m = $('#key-msg');
  m.textContent = text;
  m.className = 'small ' + (ok ? 'ok-text' : 'err-text');
}
$('#key-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const key = $('#key-input').value.trim();
  if (!/^[A-Za-z0-9_-]{43}$/.test(key)) return keyMsg('That is not a valid access key. It should be 43 characters of letters, digits, - and _.', false);
  try {
    const r = await api('/api/session', { method: 'POST', body: { key } });
    $('#key-input').value = '';
    $('#key-box').hidden = true;
    $('#key-value').textContent = '';
    $('#key-show').textContent = 'Show my key';
    keyMsg(`Key accepted. ${r.endpoints} endpoint${r.endpoints === 1 ? '' : 's'} loaded.`, true);
    if (state.es) state.es.close();
    state.ep = null;
    showWorkspace(false);
    await refreshEndpoints();
    if (state.endpoints.length) selectEndpoint(state.endpoints[0].id);
  } catch (err) {
    keyMsg(err.message, false);
  }
});

// ---------- captcha (Cloudflare Turnstile, AI generation only) ----------
const captcha = { widgetId: null, ready: null, pending: null };
function initCaptcha(siteKey) {
  if (captcha.ready) return;
  captcha.ready = new Promise((resolve, reject) => {
    window.onTurnstileLoad = () => {
      try {
        const box = $('#ts-box');
        box.hidden = false;
        captcha.widgetId = window.turnstile.render(box, {
          sitekey: siteKey,
          size: 'flexible',
          appearance: 'interaction-only',
          execution: 'execute',
          action: 'mock-generate',
          callback: (token) => captcha.pending?.resolve(token),
          'error-callback': () => captcha.pending?.reject(new Error('The verification check failed. Please try again.')),
          'expired-callback': () => window.turnstile.reset(captcha.widgetId),
        });
        resolve();
      } catch (err) {
        reject(err);
      }
    };
    const s = document.createElement('script');
    s.src = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit&onload=onTurnstileLoad';
    s.async = true;
    s.onerror = () => reject(new Error('Could not load the verification check. Check your connection or ad blocker.'));
    document.head.append(s);
  });
  captcha.ready.catch(() => {});
}
async function captchaToken() {
  if (!captcha.ready) return null; // captcha disabled (dev)
  await captcha.ready;
  const existing = window.turnstile.getResponse(captcha.widgetId);
  if (existing) return existing;
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      captcha.pending = null;
      reject(new Error('The verification check timed out. Please try again.'));
    }, 30_000);
    captcha.pending = {
      resolve: (t) => { clearTimeout(timer); captcha.pending = null; resolve(t); },
      reject: (e) => { clearTimeout(timer); captcha.pending = null; reject(e); },
    };
    window.turnstile.execute(captcha.widgetId);
  });
}
function resetCaptcha() {
  if (captcha.widgetId != null && window.turnstile) window.turnstile.reset(captcha.widgetId);
}

// ---------- mock simulator ----------
$('#m-generate').addEventListener('click', async () => {
  const btn = $('#m-generate');
  const msg = $('#m-msg');
  btn.disabled = true;
  btn.textContent = 'Generating…';
  msg.textContent = '';
  $('#m-validate-result').replaceChildren();
  const mode = $('#m-mode').value;
  let remaining = null;
  try {
    const headers = {};
    if (mode === 'ai') {
      const token = await captchaToken();
      if (token) headers['X-Turnstile-Token'] = token;
    }
    const out = await api('/api/mock/generate', {
      method: 'POST',
      headers,
      onResponse: (res) => { remaining = res.headers.get('X-AI-Remaining-Today'); },
      body: { templateId: $('#m-template').value, scenario: $('#m-scenario').value, mode, notes: $('#m-notes').value.trim() },
    });
    $('#m-payload').value = JSON.stringify(out.payload, null, 2);
    $('#m-repeat').value = out.repeat || 1;
    state.lastSchemaId = out.schemaId;
    msg.textContent = `${out.source === 'ai' ? 'AI-generated' : 'Static template'}: ${out.notes || ''}${out.warning ? ' ' + out.warning : ''}`;
    msg.className = 'small ' + (out.warning ? 'err-text' : 'muted');
    if (mode === 'ai' && remaining != null) msg.append(' ', el('span', { class: 'muted', text: `(${remaining} AI generations left today)` }));
  } catch (err) {
    msg.textContent = err.message;
    msg.className = 'small err-text';
  } finally {
    if (mode === 'ai') resetCaptcha();
    btn.disabled = false;
    btn.textContent = 'Generate';
  }
});

$('#m-validate').addEventListener('click', async () => {
  const text = $('#m-payload').value;
  if (!text.trim()) return toast('Generate or paste a payload first');
  const schemaId = state.catalog?.templateSchemas[$('#m-template').value] || state.lastSchemaId;
  try {
    renderValidation($('#m-validate-result'), await api('/api/validate', { method: 'POST', body: { body: text, builtinId: schemaId } }));
  } catch (err) {
    $('#m-validate-result').replaceChildren(resultBox(false, 'Validation error', [err.message]));
  }
});

$('#m-send').addEventListener('click', async () => {
  const payload = $('#m-payload').value;
  const out = $('#m-send-result');
  try {
    JSON.parse(payload);
  } catch {
    return out.replaceChildren(resultBox(false, 'Payload is not valid JSON'));
  }
  const mode = $$('input[name="m-target"]').find((r) => r.checked).value;
  const target = mode === 'endpoint' ? { type: 'endpoint', endpointId: $('#m-target-ep').value } : { type: 'url', url: $('#m-target-url').value.trim() };
  if (mode === 'endpoint' && !target.endpointId) return toast('Create an endpoint first');
  if (mode === 'url' && !/^https?:\/\//i.test(target.url)) return toast('Enter an http(s) target URL');
  const body = {
    payload,
    templateId: $('#m-template').value,
    target,
    repeat: Math.min(5, Math.max(1, Number($('#m-repeat').value) || 1)),
    providerHeaders: $('#m-provider-headers').checked,
  };
  if ($('#m-sign').value) body.signWith = $('#m-sign').value;
  const btn = $('#m-send');
  btn.disabled = true;
  btn.textContent = 'Sending…';
  try {
    const res = await api('/api/send', { method: 'POST', body });
    const items = res.results.map((r) => {
      const box = el('div');
      renderHttpResult(box, r);
      const label = el('p', { class: 'small muted', text: `Delivery ${r.attempt}${r.signature && r.signature.status !== 'off' ? ` · signature ${r.signature.status}` : ''}` });
      if (r.capturedId && target.type === 'endpoint' && state.ep?.id === target.endpointId) {
        label.append(' · ', el('button', { type: 'button', class: 'btn btn-sm rx-btn', text: 'Inspect', onclick: () => { selectMainTab($('#tab-requests')); selectRequest(r.capturedId); } }));
      }
      return el('div', {}, label, box);
    });
    if (res.error) items.push(resultBox(false, 'Stopped early', [res.error]));
    out.replaceChildren(el('div', { class: 'send-result' }, ...items));
    refreshEndpoints();
  } catch (err) {
    out.replaceChildren(resultBox(false, 'Send failed', [err.message]));
  } finally {
    btn.disabled = false;
    btn.textContent = 'Send';
  }
});

// ---------- boot ----------
(async function boot() {
  await loadHealth();
  try {
    await Promise.all([loadCatalog(), loadSchemas(), refreshEndpoints()]);
  } catch (err) {
    toast(err.message);
  }
  let last = null;
  try { last = localStorage.getItem('lastEndpoint'); } catch { /* ignore */ }
  if (last && state.endpoints.some((e) => e.id === last)) selectEndpoint(last);
  else if (state.endpoints.length) selectEndpoint(state.endpoints[0].id);
})();
