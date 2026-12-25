/* Web-Sentinel Dashboard — vanilla JS single-page app.
 * Scan output is attacker-controlled: every value is rendered with textContent
 * (see el()); innerHTML is only used for the constant SVG icons below. */
'use strict';

(() => {
  // ------------------------------------------------------------------ constants
  const SEVS = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];
  const SEV_RANK = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 };
  const FINAL = ['done', 'cancelled', 'error'];
  const STATUS_LABEL = { queued: 'Antre', running: 'Berjalan', done: 'Selesai', cancelled: 'Dibatalkan', error: 'Error' };
  const KIND_LABEL = { passive: 'Pasif', active: 'Aktif', intrusive: 'Intrusif' };
  const TARGET_RE = /^(https?:\/\/)?[A-Za-z0-9.\-_\[\]:]+(\/\S*)?$/;
  const HEADER_TIPS = {
    'Strict-Transport-Security': 'max-age=31536000; includeSubDomains; preload',
    'Content-Security-Policy': 'Definisikan sumber script/style tepercaya',
    'X-Frame-Options': 'DENY atau SAMEORIGIN',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'strict-origin-when-cross-origin',
    'Permissions-Policy': 'Batasi sensor & API browser yang tidak dipakai',
  };
  const RISKY_PORTS = new Set([21, 23, 445, 1433, 1521, 3306, 3389, 5432, 6379, 9200, 27017]);

  const ICONS = {
    play: '<svg viewBox="0 0 24 24"><path d="M6 4l14 8-14 8z"/></svg>',
    stop: '<svg viewBox="0 0 24 24"><rect x="6" y="6" width="12" height="12" rx="1"/></svg>',
    download: '<svg viewBox="0 0 24 24"><path d="M12 3v12m0 0-4-4m4 4 4-4M4 19h16"/></svg>',
    external: '<svg viewBox="0 0 24 24"><path d="M14 4h6v6M20 4l-9 9M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5"/></svg>',
    refresh: '<svg viewBox="0 0 24 24"><path d="M20 11a8 8 0 1 0-2.3 5.7M20 4v7h-7"/></svg>',
    copy: '<svg viewBox="0 0 24 24"><rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V5a2 2 0 0 1 2-2h8"/></svg>',
    plus: '<svg viewBox="0 0 24 24"><path d="M12 5v14M5 12h14"/></svg>',
    bell: '<svg viewBox="0 0 24 24"><path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9"/><path d="M13.73 21a2 2 0 0 1-3.46 0"/></svg>',
    search: '<svg viewBox="0 0 24 24"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></svg>',
    sun: '<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/></svg>',
    moon: '<svg viewBox="0 0 24 24"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>',
    upload: '<svg viewBox="0 0 24 24"><path d="M12 15V3m0 0-4 4m4-4 4 4M4 19h16"/></svg>',
    plug: '<svg viewBox="0 0 24 24"><path d="M12 22v-5M9 8V2M15 8V2M18 8v5a6 6 0 0 1-12 0V8z"/></svg>',
    send: '<svg viewBox="0 0 24 24"><path d="m22 2-7 20-4-9-9-4 20-7z"/></svg>',
    eye: '<svg viewBox="0 0 24 24"><path d="M1 12s4-7 11-7 11 7 11 7-4 7-11 7S1 12 1 12z"/><circle cx="12" cy="12" r="3"/></svg>',
  };

  const state = { meta: null, viewer: null };
  const app = document.getElementById('app');

  // ------------------------------------------------------------------ DOM helpers
  function el(tag, attrs, ...children) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v == null || v === false) continue;
        if (k === 'class') node.className = v;
        else if (k === 'text') node.textContent = v;
        else if (k.startsWith('on') && typeof v === 'function') node.addEventListener(k.slice(2), v);
        else if (k === 'dataset') Object.assign(node.dataset, v);
        else if (typeof v !== 'string' && k in node) node[k] = v;
        else node.setAttribute(k, v === true ? '' : String(v));
      }
    }
    return add(node, children);
  }
  function add(node, children) {
    for (const c of children.flat(Infinity)) {
      if (c == null || c === false) continue;
      node.append(c instanceof Node ? c : document.createTextNode(String(c)));
    }
    return node;
  }
  /** Cross-browser replaceChildren with fallback for Safari <14 / older WebViews. */
  function kids(node, ...children) {
    if (typeof node.replaceChildren === 'function') node.replaceChildren();
    else while (node.firstChild) node.removeChild(node.firstChild);
    return add(node, children);
  }
  function icon(name) {
    if (!ICONS[name]) return null;
    const s = el('span', { class: 'ic', 'aria-hidden': 'true' });
    s.innerHTML = ICONS[name]; // constant markup only
    return s.firstChild;
  }
  function openModal(dlg) {
    if (!dlg) return;
    if (typeof dlg.showModal === 'function') {
      if (!dlg.open) {
        try { dlg.showModal(); return; } catch { /* fallback */ }
      } else return;
    }
    dlg.setAttribute('data-open', 'true');
    dlg.setAttribute('open', '');
  }
  function closeModal(dlg) {
    if (!dlg) return;
    if (typeof dlg.close === 'function' && dlg.open) {
      try { dlg.close(); } catch { /* ignore */ }
    }
    dlg.removeAttribute('data-open');
    dlg.removeAttribute('open');
  }
  function isModalOpen(dlg) {
    return !!(dlg && (dlg.open || dlg.getAttribute('data-open') === 'true'));
  }
  function fileLoadBtn(label, accept, onLoad) {
    const inp = el('input', {
      type: 'file', accept,
      onchange: (e) => {
        const file = e.target.files && e.target.files[0];
        if (!file) return;
        const reader = new FileReader();
        reader.onload = () => { onLoad(String(reader.result || ''), file.name); e.target.value = ''; };
        reader.onerror = () => toast('Gagal membaca file dari perangkat.', 'error');
        reader.readAsText(file);
      },
    });
    return el('label', { class: 'file-pick', title: `Muat file ${accept}` }, inp, label);
  }
  function btn(label, opts = {}) {
    const { kind = '', ico, size = '', ...rest } = opts;
    return el('button', { type: 'button', class: `btn ${kind ? 'btn-' + kind : ''} ${size ? 'btn-' + size : ''}`, ...rest }, ico ? icon(ico) : null, label);
  }
  function linkBtn(label, href, opts = {}) {
    const { kind = '', ico, size = 'sm', ...rest } = opts;
    return el('a', { class: `btn ${kind ? 'btn-' + kind : ''} ${size ? 'btn-' + size : ''}`, href, ...rest }, ico ? icon(ico) : null, label);
  }
  function safeUrl(u) {
    try {
      const p = new URL(String(u));
      return p.protocol === 'http:' || p.protocol === 'https:' ? p.href : null;
    } catch { return null; }
  }
  function extLink(u, label) {
    const href = safeUrl(u);
    const text = label ?? String(u ?? '');
    return href ? el('a', { href, target: '_blank', rel: 'noopener noreferrer' }, text) : el('span', {}, text);
  }
  function mono(t) { return el('code', {}, t ?? '-'); }
  function copyText(text) {
    const done = () => toast('Disalin ke clipboard', 'ok');
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(text).then(done, () => fallbackCopy(text, done));
    } else fallbackCopy(text, done);
  }
  function fallbackCopy(text, done) {
    const ta = el('textarea');
    ta.value = text;
    ta.style.position = 'fixed'; ta.style.opacity = '0';
    document.body.append(ta); ta.select();
    try { document.execCommand('copy'); done(); } catch { toast('Gagal menyalin', 'error'); }
    ta.remove();
  }
  function copyable(text, { code = true } = {}) {
    const val = String(text ?? '');
    return el('span', { class: 'copyable' },
      code ? el('code', {}, val) : el('span', {}, val),
      el('button', { type: 'button', class: 'copy-btn', title: 'Salin', 'aria-label': 'Salin', onclick: (e) => { e.stopPropagation(); copyText(val); } }, '⧉'));
  }
  function sevBadge(sev) {
    const s = String(sev || 'INFO').toUpperCase();
    return el('span', { class: `badge sev-${SEVS.includes(s) || ['SECURE', 'ERROR'].includes(s) ? s : 'INFO'}` }, s);
  }
  function statusBadge(status) {
    return el('span', { class: `status status-${status}` }, STATUS_LABEL[status] || status);
  }
  function miniSev(counts) {
    const c = counts || {};
    return el('span', { class: 'mini-sev', title: SEVS.map((s) => `${s}: ${c[s] || 0}`).join(' · ') },
      SEVS.slice(0, 4).map((s) => el('span', { class: `c-${s} ${c[s] ? 'has' : ''}` }, c[s] || 0)));
  }
  function notice(kind, ...content) { return el('div', { class: `notice ${kind}` }, content); }
  function refCell(f) {
    const bits = [];
    if (f.owasp) bits.push(el('span', { class: 'ref-tag' }, f.owasp));
    if (f.asvs) bits.push(el('span', { class: 'ref-tag' }, `ASVS ${f.asvs}`));
    if (f.cwe) bits.push(el('a', { class: 'ref-tag', href: `https://cwe.mitre.org/data/definitions/${(f.cwe.match(/\d+/) || [''])[0]}.html`, target: '_blank', rel: 'noopener noreferrer' }, f.cwe));
    if (f.cvss_score) bits.push(el('span', { class: 'ref-tag' }, `CVSS ${f.cvss_score}`));
    return bits.length ? el('span', { class: 'ref-wrap' }, bits) : el('span', { class: 'muted' }, '—');
  }
  function detailCell(f) {
    const node = el('div', {}, el('span', {}, f.detail || '-'));
    if (f.poc_curl) {
      node.append(el('details', { class: 'remed-box' },
        el('summary', {}, 'PoC (curl)'),
        el('div', { class: 'remed-body' },
          copyable(f.poc_curl))));
    }
    if (f.remediation) {
      node.append(el('details', { class: 'remed-box' },
        el('summary', {}, 'Perbaikan'),
        el('div', { class: 'remed-body' }, f.remediation,
          ...(f.references || []).map((u) => el('div', {}, extLink(u, u))))));
    }
    return node;
  }
  function empty(text, sub, good = false) {
    return el('div', { class: `empty ${good ? 'good' : ''}` }, el('div', { class: 'big' }, good ? '✓' : '∅'), el('strong', {}, text), sub ? el('span', { class: 'small' }, sub) : null);
  }
  function section(title, count, ...content) {
    return el('section', { class: 'section' }, el('h3', {}, title, count != null ? el('span', { class: 'count' }, count) : null), content);
  }
  function stats(items) {
    return el('div', { class: 'stats' }, items.filter(Boolean).map(([k, v, tone, isText]) =>
      el('div', { class: `stat ${tone ? 'tone-' + tone : ''}` }, el('div', { class: `v ${isText ? 'text' : ''}` }, v ?? '-'), el('div', { class: 'k' }, k))));
  }
  function chips(list, tone = '') {
    if (!list || !list.length) return el('span', { class: 'muted small' }, 'Tidak ada');
    return el('div', { class: 'chips' }, list.map((x) => el('span', { class: `chip ${tone}` }, x)));
  }
  function cellText(c) { return c instanceof Node ? c.textContent : String(c ?? ''); }

  /** Table with optional live filter. rows: array of cell arrays (string|Node). */
  function dataTable(headers, rows, { filter = false, placeholder = 'Filter…', limit = 500 } = {}) {
    const wrap = el('div', { class: 'stack' });
    const tbody = el('tbody');
    const info = el('span', { class: 'muted small' });
    const indexed = rows.map((cells) => ({ cells, text: cells.map(cellText).join(' ').toLowerCase() }));
    let q = '';
    const draw = () => {
      const matched = q ? indexed.filter((r) => r.text.includes(q)) : indexed;
      kids(tbody, ...matched.slice(0, limit).map((r) => el('tr', {}, r.cells.map((c, i) => el('td', { class: i === r.cells.length - 1 ? 'wrap' : '' }, c)))));
      if (!matched.length) tbody.append(el('tr', {}, el('td', { colspan: headers.length, class: 'muted' }, 'Tidak ada yang cocok dengan filter.')));
      info.textContent = matched.length > limit ? `Menampilkan ${limit} dari ${matched.length}` : (q ? `${matched.length} dari ${indexed.length}` : '');
    };
    if (filter && rows.length > 6) {
      wrap.append(el('div', { class: 'toolbar' },
        el('input', { type: 'search', class: 'grow', placeholder, 'aria-label': placeholder, oninput: (e) => { q = e.target.value.trim().toLowerCase(); draw(); } }), info));
    } else wrap.append(info);
    wrap.append(el('div', { class: 'table-wrap' }, el('table', { class: 'data' }, el('thead', {}, el('tr', {}, headers.map((h) => el('th', {}, h)))), tbody)));
    draw();
    return wrap;
  }

  /** Numbered, filterable list for long string arrays (endpoints, scripts…). */
  function listBox(items, { placeholder = 'Filter…', limit = 400 } = {}) {
    if (!items || !items.length) return el('span', { class: 'muted small' }, 'Tidak ada');
    const ol = el('ol');
    const box = el('div', { class: 'list-box' }, ol);
    const more = el('div', { class: 'more' });
    let q = '';
    const draw = () => {
      const matched = q ? items.filter((x) => String(x).toLowerCase().includes(q)) : items;
      kids(ol, ...matched.slice(0, limit).map((x) => el('li', {}, String(x))));
      more.textContent = matched.length > limit ? `+${matched.length - limit} lainnya (gunakan filter)` : (q && !matched.length ? 'Tidak ada yang cocok.' : '');
      if (more.textContent) box.append(more); else more.remove();
    };
    draw();
    const wrap = el('div', { class: 'stack' });
    if (items.length > 8) {
      wrap.append(el('div', { class: 'toolbar' },
        el('input', { type: 'search', class: 'grow', placeholder, 'aria-label': placeholder, oninput: (e) => { q = e.target.value.trim().toLowerCase(); draw(); } }),
        btn('Salin semua', { size: 'sm', ico: 'copy', onclick: () => copyText(items.join('\n')) })));
    }
    wrap.append(box);
    return wrap;
  }

  // ------------------------------------------------------------------ formatting
  const fmtDate = (sec) => (sec ? new Date(sec * 1000).toLocaleString('id-ID', { dateStyle: 'medium', timeStyle: 'short' }) : '-');
  function fmtDur(s) {
    s = Math.max(0, Math.round(s));
    const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60), r = s % 60;
    return h ? `${h}j ${m}m` : m ? `${m}m ${r}s` : `${r}s`;
  }
  function ago(sec) {
    if (!sec) return '-';
    const d = Date.now() / 1000 - sec;
    if (d < 45) return 'baru saja';
    if (d < 3600) return `${Math.round(d / 60)} menit lalu`;
    if (d < 86400) return `${Math.round(d / 3600)} jam lalu`;
    return fmtDate(sec);
  }
  function fmtBytes(n) {
    const v = Number(n);
    if (!Number.isFinite(v)) return String(n ?? '-');
    if (v < 1024) return `${v} B`;
    if (v < 1048576) return `${(v / 1024).toFixed(1)} KB`;
    return `${(v / 1048576).toFixed(1)} MB`;
  }
  const modById = (id) => state.meta.modules.find((m) => m.id === id);
  const modByKey = (key) => state.meta.modules.find((m) => m.key === key);

  // ------------------------------------------------------------------ API & auth token
  const TOKEN_KEY = 'ws.auth.token';
  function getAuthToken() { try { return localStorage.getItem(TOKEN_KEY) || ''; } catch { return ''; } }
  function setAuthToken(tok) { try { if (tok) localStorage.setItem(TOKEN_KEY, tok); else localStorage.removeItem(TOKEN_KEY); } catch { /* ignore */ } }
  // Phone/LAN login link carries ?token=... once; store it and strip it from
  // the address bar so it does not linger in mobile browser history.
  try {
    const urlTok = new URLSearchParams(location.search).get('token');
    if (urlTok) {
      setAuthToken(urlTok);
      const clean = new URL(location.href);
      clean.searchParams.delete('token');
      history.replaceState(null, '', clean.pathname + clean.search + clean.hash);
    }
  } catch { /* ignore */ }
  function withToken(url) {
    const tok = getAuthToken();
    if (!tok) return url;
    return url + (url.includes('?') ? '&' : '?') + 'token=' + encodeURIComponent(tok);
  }

  async function api(path, { method = 'GET', body } = {}) {
    const opts = { method, headers: { Accept: 'application/json' } };
    const tok = getAuthToken();
    if (tok) opts.headers['Authorization'] = `Bearer ${tok}`;
    if (body !== undefined) {
      opts.headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(body);
    }
    let res;
    try {
      res = await fetch(path, opts);
    } catch {
      setServerState(false);
      throw new Error('Server dashboard tidak dapat dihubungi. Apakah `sentinel.py --web` masih berjalan?');
    }
    setServerState(true);
    let data = null;
    try { data = await res.json(); } catch { /* non-JSON */ }
    if (!res.ok) {
      const err = new Error((data && data.error) || `HTTP ${res.status}`);
      err.status = res.status;
      throw err;
    }
    return data;
  }

  function riskBadge(score) {
    const n = Number(score || 0);
    const cls = n >= 60 ? 'high' : n >= 25 ? 'med' : 'low';
    return el('span', { class: `risk-pill ${cls}`, title: `Skor risiko ${n}/100` }, `Risk ${n}`);
  }

  function toast(msg, kind = '') {
    const t = el('div', { class: `toast ${kind}` }, msg);
    document.getElementById('toasts').append(t);
    setTimeout(() => t.remove(), kind === 'error' ? 6000 : 3000);
  }

  // ------------------------------------------------------------------ theme & responsive shell
  const THEME_KEY = 'ws.theme.v1';
  function getInitialTheme() {
    try {
      const saved = localStorage.getItem(THEME_KEY);
      if (saved === 'dark' || saved === 'light') return saved;
    } catch { /* ignore */ }
    try {
      if (window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches) return 'light';
    } catch { /* ignore */ }
    return 'dark';
  }
  function applyTheme(theme) {
    const t = theme === 'light' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', t);
    const metaTheme = document.getElementById('meta-theme-color');
    if (metaTheme) metaTheme.setAttribute('content', t === 'light' ? '#f3f6fb' : '#0a0f1c');
    const tbtn = document.getElementById('theme-toggle');
    if (tbtn) {
      kids(tbtn, icon(t === 'light' ? 'moon' : 'sun'));
      tbtn.title = t === 'light' ? 'Beralih ke tema gelap' : 'Beralih ke tema terang';
    }
    try { localStorage.setItem(THEME_KEY, t); } catch { /* ignore */ }
  }
  function toggleTheme() {
    const cur = document.documentElement.getAttribute('data-theme') || 'dark';
    applyTheme(cur === 'dark' ? 'light' : 'dark');
  }
  function setMobileNav(open) {
    const sb = document.getElementById('sidebar');
    const scrim = document.getElementById('nav-scrim');
    const tog = document.getElementById('nav-toggle');
    if (!sb) return;
    sb.classList.toggle('open', !!open);
    if (scrim) scrim.hidden = !open;
    if (tog) tog.setAttribute('aria-expanded', open ? 'true' : 'false');
    document.body.classList.toggle('no-scroll', !!open);
  }
  function setServerState(online) {
    const node = document.getElementById('server-state');
    if (node) {
      node.className = `server-state ${online ? 'online' : 'offline'}`;
      node.lastChild.textContent = online ? `Server aktif · v${state.meta?.version || ''}` : 'Server tidak terhubung';
    }
    const pill = document.getElementById('topbar-status');
    if (pill) {
      pill.className = `topbar-pill ${online ? 'online' : 'offline'}`;
      const txt = pill.querySelector('.txt');
      if (txt) txt.textContent = online ? `v${state.meta?.version || 'Online'}` : 'Offline';
    }
  }

  function downloadBlob(name, text, type = 'application/json') {
    const url = URL.createObjectURL(new Blob([text], { type }));
    const a = el('a', { href: url, download: name });
    document.body.append(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function fileLinks(files) {
    const order = [
      ['html', 'HTML', 'external'],
      ['md', 'MD', 'download'],
      ['json', 'JSON', 'download'],
      ['sarif', 'SARIF', 'download'],
      ['sbom', 'SBOM', 'download'],
      ['xml', 'JUnit', 'download'],
      ['csv', 'CSV', 'download'],
    ];
    return el('span', { class: 'file-links' }, order.filter(([ext]) => files[ext]).map(([ext, label, ico]) => ext === 'html'
      ? linkBtn(label, withToken(`/reports/${encodeURIComponent(files[ext])}`), { ico, target: '_blank', rel: 'noopener', title: 'Buka laporan HTML di tab baru' })
      : linkBtn(label, withToken(`/reports/${encodeURIComponent(files[ext])}?dl=1`), { ico, title: `Unduh ${label}` })));
  }

  // ------------------------------------------------------------------ preferences
  const PREF_KEY = 'ws.prefs.v1';
  function loadPrefs() {
    try { return JSON.parse(localStorage.getItem(PREF_KEY)) || {}; } catch { return {}; }
  }
  function savePrefs(p) {
    try { localStorage.setItem(PREF_KEY, JSON.stringify(p)); } catch { /* ignore */ }
  }

  // ------------------------------------------------------------------ router
  let teardown = null;
  const NAV_TITLES = {
    overview: 'Executive Overview',
    new: 'Scan Baru',
    scans: 'Pemindaian',
    reports: 'Laporan Tersimpan',
    templates: 'Template & Playground',
    monitor: 'Monitoring & Workspaces',
    hub: 'Hub · Plugins, Traffic & Wordlists',
    topology: 'Attack Surface Topology',
  };
  const routes = [
    [/^#\/overview$/, viewOverview, 'overview'],
    [/^#\/new$/, viewNew, 'new'],
    [/^#\/scans$/, viewScans, 'scans'],
    [/^#\/scans\/([a-f0-9]{12})$/, (m, life) => viewScan(m[1], life), 'scans'],
    [/^#\/reports$/, viewReports, 'reports'],
    [/^#\/reports\/([^/]+)$/, (m, life) => viewReport(decodeURIComponent(m[1]), life), 'reports'],
    [/^#\/templates$/, viewTemplates, 'templates'],
    [/^#\/monitor$/, viewMonitor, 'monitor'],
    [/^#\/hub$/, viewHub, 'hub'],
    [/^#\/topology$/, viewTopology, 'topology'],
  ];

  function render() {
    if (teardown) { teardown(); teardown = null; }
    state.viewer = null;
    setMobileNav(false);
    closeFindingDrawer();
    const [hash, qs = ''] = (location.hash || '#/overview').split('?');
    for (const [re, fn, nav] of routes) {
      const m = hash.match(re);
      if (!m) continue;
      const life = { alive: true, cleanups: [], on(f) { this.cleanups.push(f); }, path: hash, params: new URLSearchParams(qs) };
      teardown = () => { life.alive = false; life.cleanups.forEach((f) => f()); };
      document.querySelectorAll('[data-nav]').forEach((a) => a.classList.toggle('active', a.dataset.nav === nav));
      const tt = document.getElementById('topbar-title');
      if (tt) tt.textContent = NAV_TITLES[nav] || 'Web-Sentinel';
      kids(app);
      window.scrollTo(0, 0);
      fn(m, life);
      return;
    }
    location.replace('#/overview');
  }

  function poll(life, fn, interval) {
    let timer;
    const tick = async () => {
      if (!life.alive) return;
      let again = true;
      try { again = (await fn()) !== false; } catch (e) { again = e.status !== 404; }
      if (life.alive && again) timer = setTimeout(tick, interval);
    };
    tick();
    life.on(() => clearTimeout(timer));
  }

  function pageHead({ crumb, title, sub, actions }) {
    return el('header', { class: 'page-head' },
      el('div', {},
        crumb ? el('div', { class: 'crumb' }, crumb) : null,
        el('h1', {}, title),
        sub ? el('p', {}, sub) : null),
      actions ? el('div', { class: 'actions' }, actions) : null);
  }

  // ================================================================== VIEW: new scan
  function viewNew(_m, life) {
    const meta = state.meta;
    const prefs = loadPrefs();
    let prefill = null;
    try { prefill = JSON.parse(sessionStorage.getItem('ws.prefill')); sessionStorage.removeItem('ws.prefill'); } catch { /* ignore */ }
    const initialModules = new Set(prefill?.modules || prefs.modules || meta.presets[1].modules);

    // --- target
    const targetInput = el('input', {
      type: 'text', id: 'f-target', class: 'input-xl', placeholder: 'example.com atau https://app.example.com',
      autocomplete: 'off', spellcheck: 'false', list: 'recent-targets', value: prefill?.target || '',
      'aria-describedby': 'target-hint',
    });
    const targetErr = el('div', { class: 'err', hidden: true });
    const targetField = el('div', { class: 'field' },
      el('label', { for: 'f-target' }, 'Target'),
      targetInput,
      el('datalist', { id: 'recent-targets' }, (prefs.recent || []).map((t) => el('option', { value: t }))),
      el('div', { class: 'hint', id: 'target-hint' }, 'Domain atau URL lengkap. Tanpa skema, otomatis memakai https://'),
      targetErr);

    // --- modules
    const checks = {};
    const cardEls = {};
    const cards = meta.modules.map((m) => {
      const isInit = initialModules.has(m.id);
      const input = el('input', { type: 'checkbox', value: m.id, checked: isInit, onchange: refresh });
      checks[m.id] = input;
      const card = el('label', { class: `mod-card ${isInit ? 'checked' : ''}` }, input,
        el('span', { class: 'mod-num' }, m.id),
        el('span', { class: 'mod-body' },
          el('span', { class: 'mod-name' }, m.name),
          el('span', { class: 'mod-desc' }, m.desc),
          el('span', { class: 'mod-tags' },
            el('span', { class: `tag tag-${m.kind}` }, KIND_LABEL[m.kind]),
            m.depends ? el('span', { class: 'tag' }, `butuh ${m.depends.join(', ')}`) : null)));
      cardEls[m.id] = card;
      return card;
    });
    const selected = () => meta.modules.map((m) => m.id).filter((id) => checks[id].checked);
    const setSelected = (ids) => { const s = new Set(ids); for (const id in checks) checks[id].checked = s.has(id); refresh(); };

    const presetBtns = meta.presets.map((p) => el('button', { type: 'button', title: p.desc, onclick: () => {
      if (p.profile) {
        f.profile.value = p.profile;
        syncProfileDefaults(p.profile);
      }
      setSelected(p.modules);
    } }, p.name));
    const presetBar = el('div', { class: 'segmented', role: 'group', 'aria-label': 'Preset modul' }, presetBtns,
      el('button', { type: 'button', onclick: () => setSelected([]) }, 'Kosongkan'));
    const hints = el('div', { class: 'stack' });

    // --- profile & advanced
    const d = meta.defaults;
    const initProfile = prefill?.profile || prefs.profile || d.profile || 'appsec';
    const f = {
      profile: el('select', { id: 'f-profile', onchange: (e) => { syncProfileDefaults(e.target.value); refresh(); } },
        [
          ['appsec', 'AppSec / Compliance (Lengkap — termasuk hardening header, cookie, DNS)'],
          ['bugbounty', 'Bug Bounty (High-Signal — bebas noise N/A, prioritas target & takeover)'],
          ['critical', 'Critical Hunt (critical/high saja — DAST prioritas, BOLA, takeover & exploit chaining)'],
        ].map(([v, l]) => el('option', { value: v, selected: initProfile === v }, l))),
      workspace: el('input', { type: 'text', id: 'f-workspace', placeholder: 'default (mis. acme-bounty, payments-q4)', value: prefs.workspace || d.workspace || 'default', spellcheck: 'false' }),
      threads: el('input', { type: 'number', id: 'f-threads', min: 1, max: 100, value: String(prefs.threads ?? d.threads) }),
      timeout: el('input', { type: 'number', id: 'f-timeout', min: 0.5, max: 120, step: 0.5, value: String(prefs.timeout ?? d.timeout) }),
      delay: el('input', { type: 'number', id: 'f-delay', min: 0, max: 30, step: 0.1, value: String(prefs.delay ?? d.delay) }),
      format: el('select', { id: 'f-format' },
        [['all', 'Standar (MD, JSON, HTML, SARIF)'], ['full', 'Lengkap (+ JUnit XML, CSV & CycloneDX SBOM)'], ['sbom', 'CycloneDX 1.5 SBOM (.cdx.json)'], ['html', 'HTML saja'], ['json', 'JSON saja'], ['md', 'Markdown saja'], ['sarif', 'SARIF saja'], ['junit', 'JUnit XML saja'], ['csv', 'CSV saja'], ['none', 'Jangan simpan']]
          .map(([v, l]) => el('option', { value: v, selected: (prefs.format ?? d.format) === v }, l))),
      maxsub: el('input', { type: 'number', id: 'f-maxsub', min: 0, max: 50, value: String(prefs.maxsub ?? ((initProfile === 'bugbounty' || initProfile === 'critical') ? 15 : (d.max_sub_scan ?? 5))) }),
      maxpages: el('input', { type: 'number', id: 'f-maxpages', min: 1, max: 500, value: String(prefs.maxpages ?? ((initProfile === 'bugbounty' || initProfile === 'critical') ? 60 : (d.max_pages ?? 30))) }),
      maxscripts: el('input', { type: 'number', id: 'f-maxscripts', min: 1, max: 200, value: String(prefs.maxscripts ?? d.max_scripts ?? 40) }),
      proxy: el('input', { type: 'text', id: 'f-proxy', placeholder: 'http://127.0.0.1:8080', value: prefs.proxy || '', spellcheck: 'false' }),
      headers: el('textarea', { id: 'f-headers', rows: 3, placeholder: 'Authorization: Bearer eyJ...\nX-Api-Key: ...', spellcheck: 'false' }),
      cookie: el('input', { type: 'text', id: 'f-cookie', placeholder: 'PHPSESSID=abc; token=xyz', spellcheck: 'false', autocomplete: 'off' }),
      authprof: el('textarea', { id: 'f-authprof', rows: 2, placeholder: 'Path file auth.json atau JSON inline {"type":"json_login", ...}', spellcheck: 'false' }),
      authprof2: el('textarea', { id: 'f-authprof2', rows: 2, placeholder: 'Path/JSON akun sekunder untuk BOLA/IDOR & differential AuthZ (Modul 12)', spellcheck: 'false' }),
      wordlist: el('input', { type: 'text', id: 'f-wordlist', placeholder: '/path/to/common.txt', value: prefs.wordlist || '', spellcheck: 'false' }),
      wlprof: el('select', { id: 'f-wlprof' },
        el('option', { value: '', selected: !(prefill?.wordlist_profile || prefs.wlprof) }, 'Default built-in (~95 paths)'),
        ...(meta.wordlist_profiles || []).map((w) => el('option', { value: w.id, selected: (prefill?.wordlist_profile || prefs.wlprof) === w.id }, `${w.id} — ${w.name} (${w.count} paths)`))),
      scoperules: el('textarea', { id: 'f-scoperules', rows: 2, placeholder: '*.example.com\n!staging.example.com\n!/admin/delete*', spellcheck: 'false', value: prefill?.scope_rules || prefs.scoperules || '' }),
      orgname: el('input', { type: 'text', id: 'f-orgname', placeholder: 'Acme Corp (opsional untuk branding laporan)', value: prefs.orgname || '', spellcheck: 'false' }),
      reptitle: el('input', { type: 'text', id: 'f-reptitle', placeholder: 'Q4 External Security Assessment (opsional)', value: prefs.reptitle || '', spellcheck: 'false' }),
      tags: el('input', { type: 'text', id: 'f-tags', placeholder: 'api, cloud, php, exposure', value: prefs.tags || '', spellcheck: 'false' }),
      packs: el('input', { type: 'text', id: 'f-packs', placeholder: 'quick-wins, cloud-devops, api-graphql, v4-dsl', value: prefs.packs || '', spellcheck: 'false' }),
      severity: el('input', { type: 'text', id: 'f-severity', placeholder: 'critical, high', value: prefs.severity || '', spellcheck: 'false' }),
      exclude: el('textarea', { id: 'f-exclude', rows: 2, placeholder: '/logout\n/admin/delete*', spellcheck: 'false', value: prefs.exclude || '' }),
      impsubs: el('textarea', { id: 'f-impsubs', rows: 2, placeholder: 'Path file subfinder.txt atau tempel 1 subdomain per baris', spellcheck: 'false' }),
      impurls: el('textarea', { id: 'f-impurls', rows: 2, placeholder: 'Path file gau.txt atau tempel 1 URL (http/https) per baris', spellcheck: 'false' }),
      imphar: el('textarea', { id: 'f-imphar', rows: 2, placeholder: 'Path file .har lokal atau tempel JSON HAR 1.2 (DevTools)', spellcheck: 'false', value: prefill?.import_har || '' }),
      impburp: el('textarea', { id: 'f-impburp', rows: 2, placeholder: 'Path file burp.xml lokal atau tempel Burp Suite Save Items XML', spellcheck: 'false', value: prefill?.import_burp || '' }),
      plugins: el('input', { type: 'text', id: 'f-plugins', placeholder: (meta.plugins || []).map((p) => p.id).join(', ') || 'Filter plugin ID (kosong = semua aktif)', value: prefs.plugins || '', spellcheck: 'false' }),
      oasturl: el('input', { type: 'text', id: 'f-oasturl', placeholder: 'https://oast.example.com/{{token}}', value: prefs.oasturl || '', spellcheck: 'false' }),
      oastpoll: el('input', { type: 'text', id: 'f-oastpoll', placeholder: 'https://oast.example.com/poll (opsional)', value: prefs.oastpoll || '', spellcheck: 'false' }),
      oastlisten: el('input', { type: 'text', id: 'f-oastlisten', placeholder: '127.0.0.1:8899 (listener lokal)', value: prefs.oastlisten || '', spellcheck: 'false' }),
      oastpublic: el('input', { type: 'text', id: 'f-oastpublic', placeholder: 'http://public-ip:8899 (jika di balik NAT)', value: prefs.oastpublic || '', spellcheck: 'false' }),
      blind: el('input', { type: 'checkbox', id: 'f-blind', checked: prefs.blind !== false }),
      asynchttp: el('input', { type: 'checkbox', id: 'f-asynchttp', checked: !!prefs.asynchttp }),
      http2: el('input', { type: 'checkbox', id: 'f-http2', checked: !!prefs.http2 }),
      spa: el('input', { type: 'checkbox', id: 'f-spa', checked: !!prefs.spa }),
      writeprobes: el('input', { type: 'checkbox', id: 'f-writeprobes', checked: !!prefs.writeprobes }),
      csrfverify: el('input', { type: 'checkbox', id: 'f-csrfverify', checked: !!prefs.csrfverify }),
      sessionreplay: el('input', { type: 'checkbox', id: 'f-sessionreplay', checked: !!prefs.sessionreplay }),
    };
    function syncProfileDefaults(prof) {
      if (prof === 'bugbounty' || prof === 'critical') {
        if (String(f.maxsub.value) === '5') f.maxsub.value = '15';
        if (String(f.maxpages.value) === '30') f.maxpages.value = '60';
      } else {
        if (String(f.maxsub.value) === '15') f.maxsub.value = '5';
        if (String(f.maxpages.value) === '60') f.maxpages.value = '30';
      }
    }
    const fld = (id, label, input, hint, extraHead = null) => el('div', { class: 'field' },
      extraHead ? el('div', { class: 'field-head' }, el('label', { for: id }, label), extraHead) : el('label', { for: id }, label),
      input,
      hint ? el('div', { class: 'hint' }, hint) : null);
    const profileField = el('div', { class: 'fields-grid' },
      fld('f-profile', 'Profil Audit', f.profile, 'Bug Bounty menyaring noise; Critical Hunt fokus jalur critical/high + chaining (isi dua auth profile agar BOLA lintas akun teruji).'),
      fld('f-workspace', 'Workspace / Project', f.workspace, 'Kelompokkan banyak target dalam 1 program SQLite untuk Risk Score & laporan konsolidasi.'));
    const advanced = el('details', { class: 'advanced', open: !!(prefill?.import_har || prefill?.import_burp || prefill?.wordlist_profile || prefs.proxy || prefs.wordlist || prefs.exclude || prefs.tags || prefs.oasturl || prefs.oastlisten) },
      el('summary', {}, 'Opsi lanjutan', el('span', { class: 'muted small' }, '— threads, crawl, OAST, external import, auth profile, proxy')),
      el('div', { class: 'advanced-body' },
        el('div', { class: 'fields-grid' },
          fld('f-threads', 'Threads', f.threads, 'Worker paralel'),
          fld('f-timeout', 'Timeout (detik)', f.timeout, 'Per request HTTP'),
          fld('f-delay', 'Delay (detik)', f.delay, 'Jeda antar request'),
          fld('f-format', 'Format laporan', f.format)),
        el('div', { class: 'fields-grid' },
          fld('f-maxsub', 'Deep-scan subdomain', f.maxsub, 'Maks. host hidup (0 = mati, maks 50)'),
          fld('f-maxpages', 'Maks. halaman crawler', f.maxpages, 'Batas halaman Modul 4 (1-500)'),
          fld('f-maxscripts', 'Maks. JS bundle', f.maxscripts, 'Batas inspeksi script & SourceMap')),
        el('div', { class: 'fields-grid' },
          fld('f-proxy', 'Upstream proxy', f.proxy, 'Burp Suite / OWASP ZAP'),
          fld('f-wlprof', 'Profil Wordlist Fuzzer (Modul 5)', f.wlprof, 'Profil kurasi bawaan sadar-tech (quick/api/cloud/backup/full)'),
          fld('f-wordlist', 'Custom wordlist', f.wordlist, 'Path file lokal (override profil wordlist)')),
        el('div', { class: 'fields-grid' },
          fld('f-orgname', 'Client / Organization Name', f.orgname, 'Branding nama klien di HTML/MD/Diff/Workspace reports'),
          fld('f-reptitle', 'Custom Report Title', f.reptitle, 'Judul deliverable kustom di laporan eksekutif')),
        el('div', { class: 'fields-grid' },
          fld('f-packs', 'Template Pack kurasi', f.packs, 'Mis. quick-wins, cloud-devops, api-graphql, java-spring, v4-dsl'),
          fld('f-tags', 'Filter tag template', f.tags, 'Pisahkan koma (Modul 7)'),
          fld('f-severity', 'Filter severity template', f.severity, 'Mis. critical,high (Modul 7)')),
        el('div', { class: 'fields-grid' },
          fld('f-oasturl', 'OAST External URL', f.oasturl, 'Blind SSRF/XXE/Template ({{token}})'),
          fld('f-oastpoll', 'OAST Poll URL', f.oastpoll, 'Opsional untuk polling callback eksternal')),
        el('div', { class: 'fields-grid' },
          fld('f-oastlisten', 'OAST Local Listener', f.oastlisten, 'Bind listener HTTP lokal (host:port)'),
          fld('f-oastpublic', 'OAST Public URL', f.oastpublic, 'URL iklan jika listener di balik NAT/tunnel')),
        fld('f-impsubs', 'Import Subdomains (subfinder/amass)', f.impsubs, 'Path file lokal atau tempel daftar subdomain (1 per baris).'),
        fld('f-impurls', 'Import URLs (katana/gau/waymore)', f.impurls, 'Path file lokal atau tempel daftar URL (1 per baris) untuk DAST & AuthZ.'),
        el('div', { class: 'fields-grid' },
          fld('f-imphar', 'Import Browser HAR 1.2', f.imphar, 'Ekstrak endpoint terautentikasi, form, JSON API & JWT. Tidak disimpan di browser.',
            fileLoadBtn('Pilih .har', '.har,.json', (txt, nm) => { f.imphar.value = txt; toast(`HAR dimuat: ${nm}`, 'ok'); })),
          fld('f-impburp', 'Import Burp Suite XML', f.impburp, 'Ekstrak request base64/raw dari Burp Save Items XML. Tidak disimpan di browser.',
            fileLoadBtn('Pilih .xml', '.xml', (txt, nm) => { f.impburp.value = txt; toast(`Burp XML dimuat: ${nm}`, 'ok'); }))),
        fld('f-plugins', 'Filter AuditPlugin (opsional)', f.plugins, 'Pisahkan koma ID plugin yang ingin dijalankan; kosongkan untuk menjalankan semua plugin terdaftar.'),
        fld('f-scoperules', 'Program Scope Rules (HackerOne / JSON)', f.scoperules, 'Aturan in-scope (*.example.com) & out-of-scope (!staging.example.com, !/logout) atau path file scope.',
          fileLoadBtn('Pilih file', '.txt,.json', (txt, nm) => { f.scoperules.value = txt; toast(`Scope dimuat: ${nm}`, 'ok'); })),
        fld('f-exclude', 'Scope exclude', f.exclude, 'Glob/prefix path yang dilewati crawler & DAST. Satu per baris.'),
        el('label', { class: 'checkline', for: 'f-blind' }, f.blind,
          el('span', {}, 'Aktifkan uji blind time-based (SQLi & command injection). ',
            el('span', { class: 'muted' }, 'Lebih teliti tapi lebih lambat.'))),
        el('label', { class: 'checkline', for: 'f-writeprobes' }, f.writeprobes,
          el('span', {}, 'Aktifkan BFLA Write Probes di Modul 12 ',
            el('span', { class: 'muted' }, '(menguji otorisasi endpoint tulis OpenAPI POST/PUT/PATCH/DELETE dengan body skema jinak).'))),
        el('label', { class: 'checkline', for: 'f-csrfverify' }, f.csrfverify,
          el('span', {}, 'Aktifkan Active CSRF Verification di Modul 12 ',
            el('span', { class: 'muted' }, '(opt-in: uji penolakan cross-site Origin & token anti-CSRF pada endpoint tulis berbasis cookie).'))),
        el('label', { class: 'checkline', for: 'f-sessionreplay' }, f.sessionreplay,
          el('span', {}, 'Aktifkan Session Fixation & Post-Logout Replay Check di Modul 12 ',
            el('span', { class: 'muted' }, '(opt-in: verifikasi rotasi session ID saat login & invalidasi token setelah logout lewat sesi terisolasi).'))),
        el('label', { class: 'checkline', for: 'f-asynchttp' }, f.asynchttp,
          el('span', {}, 'Aktifkan Async HTTP Worker (stdlib asyncio) ',
            el('span', { class: 'muted' }, '(percepat probing subdomain & batch template berskala besar tanpa dependensi eksternal).'))),
        el('label', { class: 'checkline', for: 'f-http2' }, f.http2,
          el('span', {}, 'Aktifkan HTTP/2 multiplexing ',
            el('span', { class: 'muted' }, meta.capabilities?.http2 ? '(aktif — httpx terpasang)' : '(opsional: pip install web-sentinel[http2])'))),
        el('label', { class: 'checkline', for: 'f-spa' }, f.spa,
          el('span', {}, 'Aktifkan Headless SPA Crawler (React/Vue/Next.js) ',
            el('span', { class: 'muted' }, meta.capabilities?.browser_spa ? '(aktif — playwright terpasang)' : '(opsional: pip install web-sentinel[browser])'))),
        fld('f-headers', 'Header kustom', f.headers, 'Satu header per baris. Tidak disimpan di browser.'),
        fld('f-cookie', 'Session cookie', f.cookie, 'Untuk authenticated scan. Tidak disimpan di browser.'),
        fld('f-authprof', 'Auth Profile Utama (Login Macro / Multi-Step)', f.authprof, 'Path file atau JSON profil login (multi_step, form_login, json_login, bearer, basic, opsional logout_url). Tidak disimpan di browser.'),
        fld('f-authprof2', 'Auth Profile Sekunder (BOLA / Differential AuthZ)', f.authprof2, 'Akun low-privilege untuk uji lintas-akun di Modul 12. Tidak disimpan di browser.')));

    // --- authorization + submit
    const authCheck = el('input', { type: 'checkbox', id: 'f-auth' });
    const authErr = el('div', { class: 'err field', hidden: true });
    const summary = el('span', { class: 'summary' });
    const submit = btn('Mulai Scan', { kind: 'primary', size: 'lg', ico: 'play', type: 'submit' });
    submit.type = 'submit';

    const form = el('form', { class: 'card stack', novalidate: true, onsubmit: onSubmit, onkeydown: (e) => { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) { e.preventDefault(); form.requestSubmit(); } } },
      targetField,
      profileField,
      el('div', { class: 'field' },
        el('div', { class: 'card-title' }, el('span', { class: 'field-label' }, 'Modul'), presetBar),
        el('div', { class: 'module-grid' }, cards)),
      hints,
      advanced,
      el('label', { class: 'checkline', for: 'f-auth' }, authCheck,
        el('span', {}, 'Saya memiliki ', el('strong', {}, 'izin tertulis'), ' untuk melakukan pengujian keamanan terhadap target ini.')),
      authErr,
      el('div', { class: 'submit-bar' }, summary, el('span', { class: 'actions' }, el('span', { class: 'muted small' }, el('kbd', {}, 'Ctrl'), ' + ', el('kbd', {}, 'Enter')), ' ', submit)));

    function refresh() {
      for (const id in checks) {
        if (cardEls[id]) cardEls[id].classList.toggle('checked', checks[id].checked);
      }
      const sel = selected();
      const s = new Set(sel);
      presetBtns.forEach((b, i) => {
        const pr = meta.presets[i];
        const p = pr.modules;
        const profOk = !pr.profile || pr.profile === f.profile.value;
        b.classList.toggle('active', profOk && p.length === sel.length && p.every((x) => s.has(x)));
      });
      summary.textContent = sel.length ? `${sel.length} modul dipilih · profil ${f.profile.value} · urutan ${sel.join(' → ')}` : 'Belum ada modul dipilih';
      submit.disabled = !sel.length;
      const items = [];
      for (const m of meta.modules) {
        if (!s.has(m.id) || !m.depends) continue;
        const missing = m.depends.filter((x) => !s.has(x));
        if (!missing.length) continue;
        const why = m.id === '9'
          ? 'DAST memakai form & parameter hasil Crawler. Tanpanya hanya parameter fallback / URL impor yang diuji.'
          : m.id === '12'
            ? 'Auth/Access Control memakai endpoint dari Crawler & OpenAPI untuk BOLA/differential replay.'
            : 'Threat Intel memakai versi paket dari modul Headers untuk lookup OSV.dev.';
        items.push(notice('info', el('span', {}, el('strong', {}, `${m.short}: `), why, ' '),
          btn(`Tambah modul ${missing.join(', ')}`, { size: 'sm', ico: 'plus', onclick: () => setSelected([...sel, ...missing]) })));
      }
      if (s.has('9')) items.push(notice('warn', el('span', {}, el('strong', {}, 'Intrusif: '), 'modul DAST mengirim payload injeksi (SQLi/XSS/LFI/SSRF) ke target. Pastikan ruang lingkup pengujian mengizinkannya.')));
      kids(hints, ...items);
    }

    async function onSubmit(e) {
      e.preventDefault();
      const target = targetInput.value.trim();
      let ok = true;
      targetErr.hidden = true; targetField.classList.remove('error'); authErr.hidden = true;
      if (!target || !TARGET_RE.test(target)) {
        targetErr.textContent = target ? 'Format target tidak valid.' : 'Target wajib diisi.';
        targetErr.hidden = false; targetField.classList.add('error'); ok = false;
        targetInput.focus();
      }
      if (!authCheck.checked) { authErr.textContent = 'Centang konfirmasi izin sebelum memulai scan.'; authErr.hidden = false; ok = false; }
      if (!ok) return;

      const body = {
        target,
        profile: f.profile.value,
        workspace: f.workspace.value.trim() || 'default',
        modules: selected(),
        threads: f.threads.value, timeout: f.timeout.value, delay: f.delay.value, format: f.format.value,
        proxy: f.proxy.value.trim(), headers: f.headers.value, cookie: f.cookie.value.trim(), wordlist: f.wordlist.value.trim(),
        wordlist_profile: f.wlprof.value, scope_rules: f.scoperules.value.trim(),
        org_name: f.orgname.value.trim(), report_title: f.reptitle.value.trim(),
        tags: f.tags.value.trim(), template_packs: f.packs.value.trim(), severity: f.severity.value.trim(),
        exclude: f.exclude.value, no_blind: !f.blind.checked, async_http: f.asynchttp.checked, http2: f.http2.checked, spa: f.spa.checked,
        max_sub_scan: f.maxsub.value, max_pages: f.maxpages.value, max_scripts: f.maxscripts.value,
        auth_profile: f.authprof.value.trim(), auth_profile_secondary: f.authprof2.value.trim(),
        authz_write_probes: f.writeprobes.checked,
        csrf_verify: f.csrfverify.checked,
        session_replay: f.sessionreplay.checked,
        oast_url: f.oasturl.value.trim(), oast_poll_url: f.oastpoll.value.trim(),
        oast_listen: f.oastlisten.value.trim(), oast_public_url: f.oastpublic.value.trim(),
        import_subdomains: f.impsubs.value, import_urls: f.impurls.value,
        import_har: f.imphar.value, import_burp: f.impburp.value,
        enabled_plugins: f.plugins.value.trim(),
        authorized: true,
      };
      submit.disabled = true;
      try {
        const job = await api('/api/jobs', { method: 'POST', body });
        const recent = [target, ...(prefs.recent || []).filter((t) => t !== target)].slice(0, 12);
        savePrefs({
          profile: body.profile, workspace: body.workspace, modules: body.modules, threads: body.threads, timeout: body.timeout, delay: body.delay,
          format: body.format, proxy: body.proxy, wordlist: body.wordlist, wlprof: body.wordlist_profile,
          scoperules: body.scope_rules, orgname: body.org_name, reptitle: body.report_title, tags: body.tags, packs: body.template_packs, severity: body.severity, plugins: body.enabled_plugins,
          exclude: f.exclude.value, blind: f.blind.checked, asynchttp: f.asynchttp.checked, http2: f.http2.checked, spa: f.spa.checked,
          writeprobes: f.writeprobes.checked, csrfverify: f.csrfverify.checked, sessionreplay: f.sessionreplay.checked,
          maxsub: f.maxsub.value, maxpages: f.maxpages.value, maxscripts: f.maxscripts.value,
          oasturl: body.oast_url, oastpoll: body.oast_poll_url, oastlisten: body.oast_listen, oastpublic: body.oast_public_url,
          recent,
        });
        toast(job.status === 'queued' && state.lastStatus?.running ? 'Scan masuk antrean' : 'Scan dimulai', 'ok');
        refreshStatus();
        location.hash = `#/scans/${job.id}`;
      } catch (err) {
        toast(err.message, 'error');
        submit.disabled = false;
      }
    }

    // --- aside
    const recentJobs = el('div', { class: 'card list-card' }, el('div', { class: 'card-title' }, el('h3', {}, 'Pemindaian sesi ini'), el('a', { href: '#/scans', class: 'small' }, 'Lihat semua')), el('div', { class: 'row' }, el('div', { class: 'skeleton grow' })));
    const recentReports = el('div', { class: 'card list-card' }, el('div', { class: 'card-title' }, el('h3', {}, 'Laporan terbaru'), el('a', { href: '#/reports', class: 'small' }, 'Lihat semua')), el('div', { class: 'row' }, el('div', { class: 'skeleton grow' })));
    const caps = meta.capabilities || {};
    const plugins = meta.plugins || [];
    const tips = el('div', { class: 'card stack small' },
      el('h3', {}, 'Hybrid Engine v5 & Pipeline'),
      el('div', { class: 'chips' },
        el('span', { class: 'chip good' }, `YAML: ${caps.yaml_engine || 'yaml_lite'}`),
        el('span', { class: `chip ${caps.http2 ? 'good' : ''}` }, caps.http2 ? 'HTTP/2' : 'HTTP/1.1'),
        el('span', { class: `chip ${caps.browser_spa ? 'good' : ''}` }, caps.browser_spa ? 'SPA Ready' : 'Static Crawl'),
        plugins.length ? el('span', { class: 'chip warn' }, `${plugins.length} Plugin`) : null),
      el('div', { class: 'muted' }, 'Modul 1 → 12 berjalan berurutan dan saling berkorelasi:'),
      el('ul', { class: 'muted' },
        el('li', {}, el('b', {}, '1 & 10 → Prober & 11'), ' live web prober prioritas + cek Subdomain Takeover'),
        el('li', {}, el('b', {}, '3 & 4 → 8'), ' versi JS & banner server dicek ke OSV.dev'),
        el('li', {}, el('b', {}, '4 → 9 & 12'), ' OpenAPI/GraphQL, SourceMap & URL impor jadi vektor DAST + BOLA/JWT')));

    app.append(el('div', { class: 'page' },
      pageHead({ title: 'Scan Baru', sub: 'Pilih target dan modul, lalu pantau hasilnya secara langsung.' }),
      el('div', { class: 'grid-main' }, form, el('aside', { class: 'stack' }, recentJobs, recentReports, tips))));
    refresh();
    if (!prefill?.target) targetInput.focus();

    api('/api/jobs').then(({ jobs }) => {
      if (!life.alive) return;
      const rows = jobs.slice(0, 5).map(jobRowCompact);
      kids(recentJobs, recentJobs.firstChild, ...(rows.length ? rows : [el('div', { class: 'row muted small' }, 'Belum ada pemindaian di sesi ini.')]));
    }).catch(() => {});
    api('/api/reports').then(({ reports }) => {
      if (!life.alive) return;
      const rows = reports.filter((r) => r.files.json).slice(0, 5).map((r) =>
        el('a', { class: 'row', href: `#/reports/${encodeURIComponent(r.files.json)}` },
          el('span', { class: 'grow' }, el('span', { class: 't' }, r.target || r.base), el('span', { class: 's' }, r.scan_time || fmtDate(r.mtime))),
          miniSev(r.counts)));
      kids(recentReports, recentReports.firstChild, ...(rows.length ? rows : [el('div', { class: 'row muted small' }, 'Belum ada laporan tersimpan.')]));
    }).catch(() => {});
  }

  function jobRowCompact(j) {
    return el('a', { class: 'row', href: `#/scans/${j.id}` },
      el('span', { class: 'grow' }, el('span', { class: 't' }, j.target), el('span', { class: 's' }, `${j.modules.length} modul · ${ago(j.created)}`)),
      j.status === 'done' ? miniSev(j.counts) : statusBadge(j.status));
  }

  // ================================================================== VIEW: scan list
  function viewScans(_m, life) {
    const ckptHost = el('div');
    const body = el('div', {}, el('div', { class: 'card' }, el('div', { class: 'skeleton' })));
    app.append(el('div', { class: 'page' },
      pageHead({ title: 'Pemindaian', sub: 'Scan aktif & checkpoint yang bisa dilanjutkan. Riwayat permanen ada di Monitoring & Laporan.', actions: [linkBtn('Scan Baru', '#/new', { kind: 'primary', size: '', ico: 'plus' })] }),
      ckptHost,
      body));

    api('/api/checkpoints').then(({ checkpoints }) => {
      if (!life.alive || !checkpoints || !checkpoints.length) return;
      kids(ckptHost, el('div', { class: 'card stack' },
        el('h3', {}, 'Checkpoint Tersedia (Dapat Dilanjutkan)'),
        dataTable(['ID', 'Target', 'Selesai', 'Terakhir', 'Aksi'], checkpoints.map((c) => [
          mono(c.scan_id), mono(c.target), `${c.completed_modules.length}/${c.planned_modules.length} modul`, ago(c.updated_at),
          btn('Lanjutkan', { size: 'sm', kind: 'primary', ico: 'play', onclick: async () => {
            try {
              const j = await api(`/api/checkpoints/${c.scan_id}/resume`, { method: 'POST', body: {} });
              toast('Melanjutkan scan dari checkpoint', 'ok');
              location.hash = `#/scans/${j.id}`;
            } catch (err) { toast(err.message, 'error'); }
          } }),
        ]))));
    }).catch(() => {});

    poll(life, async () => {
      const { jobs } = await api('/api/jobs');
      if (!life.alive) return false;
      if (!jobs.length) {
        kids(body, el('div', { class: 'empty' }, el('div', { class: 'big' }, '⌁'), el('strong', {}, 'Belum ada pemindaian'),
          el('span', { class: 'small' }, 'Mulai scan pertama kamu dari halaman Scan Baru.'), linkBtn('Scan Baru', '#/new', { kind: 'primary', ico: 'plus' })));
        return true;
      }
      const rows = jobs.map((j) => {
        const dur = j.started ? fmtDur((j.finished || Date.now() / 1000) - j.started) : '-';
        const tr = el('tr', { class: 'clickable', onclick: () => { location.hash = `#/scans/${j.id}`; } },
          el('td', {}, statusBadge(j.status), j.status === 'running' && j.current ? el('div', { class: 'muted small' }, `Modul ${j.current}: ${modById(j.current)?.short || ''}`) : null),
          el('td', {}, el('a', { href: `#/scans/${j.id}`, class: 'mono' }, j.target)),
          el('td', {}, el('div', { class: 'chips' }, j.modules.map((id) => el('span', { class: `chip ${j.failed[id] ? 'bad' : j.completed.includes(id) ? 'good' : ''}`, title: modById(id)?.name }, id)))),
          el('td', { class: 'nowrap' }, fmtDate(j.created), el('div', { class: 'muted small' }, dur)),
          el('td', {}, miniSev(j.counts)),
          el('td', {}, j.saved_files.length ? fileLinks(Object.fromEntries(j.saved_files.map((n) => [n.split('.').pop(), n]))) : el('span', { class: 'muted small' }, '-')));
        tr.querySelectorAll('a').forEach((a) => a.addEventListener('click', (e) => e.stopPropagation()));
        return tr;
      });
      kids(body, el('div', { class: 'table-wrap' }, el('table', { class: 'data' },
        el('thead', {}, el('tr', {}, ['Status', 'Target', 'Modul', 'Waktu', 'Temuan', 'Laporan'].map((h) => el('th', {}, h)))),
        el('tbody', {}, rows))));
      return true;
    }, 2000);
  }

  // ================================================================== VIEW: scan detail
  function viewScan(id, life) {
    const consoleView = ConsoleView();
    const viewer = ResultsViewer({ extraTabs: [{ id: 'console', label: 'Konsol', node: consoleView.node }], initialTab: 'console', route: life, topologyLoader: () => api(`/api/jobs/${id}/topology`) });
    state.viewer = viewer;

    const title = el('h1', { class: 'mono' }, '…');
    const meta = el('div', { class: 'meta-row' });
    const actions = el('div', { class: 'actions' });
    const bar = el('div', {});
    const progress = el('div', { class: 'progress' }, bar);
    const stepper = el('div', { class: 'stepper' });
    const banner = el('div', {});

    app.append(el('div', { class: 'page' },
      el('header', { class: 'page-head' },
        el('div', {}, el('div', { class: 'crumb' }, el('a', { href: '#/scans' }, 'Pemindaian'), '›', el('span', {}, 'Detail')), title, meta),
        actions),
      el('div', { class: 'card stack' }, progress, stepper),
      banner,
      viewer.node));

    let since = 0, rv = -1, lastKey = '', finalSeen = false, job = null;
    const tick = setInterval(() => { if (job && job.status === 'running') drawMeta(job); }, 1000);
    life.on(() => clearInterval(tick));

    function drawMeta(j) {
      const dur = j.started ? fmtDur((j.finished || Date.now() / 1000) - j.started) : null;
      const o = j.options;
      const tel = j.telemetry || {};
      kids(meta,
        statusBadge(j.status),
        riskBadge(j.risk_score),
        el('span', {}, el('b', {}, 'URL '), extLink(j.url || j.target)),
        el('span', {}, el('b', {}, 'Dibuat '), fmtDate(j.created)),
        dur ? el('span', {}, el('b', {}, 'Durasi '), dur) : null,
        tel.requests ? el('span', {}, el('b', {}, 'HTTP '), `${tel.requests} req · ${tel.avg_latency_ms || 0}ms${tel.throttled ? ` · ${tel.throttled} 429` : ''}`) : null,
        o.async_http ? el('span', { class: 'chip good' }, 'Async HTTP') : null,
        (o.workspace && o.workspace !== 'default') ? el('span', { class: 'chip' }, `WS: ${o.workspace}`) : null,
        (o.template_packs && o.template_packs.length) ? el('span', { class: 'chip' }, `Packs: ${o.template_packs.join(', ')}`) : null,
        el('span', {}, el('b', {}, 'Threads '), o.threads, ' · ', el('b', {}, 'Timeout '), `${o.timeout}s`, o.delay ? [' · ', el('b', {}, 'Delay '), `${o.delay}s`] : null),
        o.proxy ? el('span', {}, el('b', {}, 'Proxy '), o.proxy) : null,
        o.auth_headers ? el('span', {}, el('b', {}, 'Auth '), `${o.auth_headers} header`) : null,
        (o.exclude && o.exclude.length) ? el('span', {}, el('b', {}, 'Exclude '), o.exclude.join(', ')) : null,
        o.blind === false ? el('span', {}, el('b', {}, 'Blind '), 'mati') : null);
    }

    function drawStatic(j) {
      title.textContent = j.target;
      drawMeta(j);
      const done = j.completed.length;
      bar.style.width = `${Math.round((done / j.modules.length) * 100)}%`;
      progress.classList.toggle('done', FINAL.includes(j.status));
      kids(stepper, ...j.modules.map((mid) => {
        const m = modById(mid);
        let cls = '';
        if (j.failed[mid]) cls = 'failed';
        else if (j.completed.includes(mid)) cls = 'done';
        else if (j.current === mid) cls = 'running';
        else if (FINAL.includes(j.status)) cls = 'skipped';
        const clickable = cls === 'done' || cls === 'failed';
        return el(clickable ? 'button' : 'span', {
          type: clickable ? 'button' : null, class: `step ${cls}`, title: j.failed[mid] || m.name,
          onclick: clickable ? () => viewer.openModule(m.key) : null,
        }, el('span', { class: 'ic' }, el('span', {}, cls === 'done' ? '✓' : cls === 'failed' ? '!' : mid)), m.short);
      }));

      const acts = [];
      if (!FINAL.includes(j.status)) {
        acts.push(btn(j.cancel_requested ? 'Menghentikan…' : 'Hentikan', {
          kind: 'danger', ico: 'stop', disabled: j.cancel_requested,
          title: 'Scan berhenti setelah modul yang sedang berjalan selesai',
          onclick: async (e) => {
            e.currentTarget.disabled = true;
            try { await api(`/api/jobs/${id}/cancel`, { method: 'POST', body: {} }); toast('Permintaan berhenti dikirim'); } catch (err) { toast(err.message, 'error'); }
          },
        }));
      }
      if (j.saved_files.length) {
        const files = Object.fromEntries(j.saved_files.map((n) => [n.split('.').pop(), n]));
        acts.push(fileLinks(files));
        if (files.json) acts.push(linkBtn('Buka di Laporan', `#/reports/${encodeURIComponent(files.json)}`, { kind: 'ghost' }));
      }
      if (FINAL.includes(j.status)) {
        acts.push(btn('Scan ulang', {
          ico: 'refresh', onclick: () => {
            sessionStorage.setItem('ws.prefill', JSON.stringify({ target: j.target, modules: j.modules }));
            location.hash = '#/new';
          },
        }));
      }
      kids(actions, ...acts);

      const msgs = [];
      if (j.status === 'queued') msgs.push(notice('info', 'Menunggu slot worker tersedia.'));
      if (j.cancel_requested && j.status === 'running') msgs.push(notice('warn', 'Menghentikan modul yang sedang berjalan secara kooperatif…'));
      if (j.status === 'error') msgs.push(notice('error', el('strong', {}, 'Scan gagal: '), j.error || 'Error tidak diketahui'));
      if (j.status === 'cancelled') msgs.push(notice('warn', 'Scan dibatalkan. Hasil modul yang sempat selesai tetap ditampilkan dan disimpan.'));
      kids(banner, ...msgs);
    }

    function applyJobUpdate(j) {
      job = j;
      if (j.log) {
        since = j.log.next;
        consoleView.push(j.log.lines || []);
      }
      viewer.setProgress({ modules: j.modules, completed: j.completed, current: j.current, failed: j.failed, status: j.status });
      if (j.results) { rv = j.results_version; viewer.update(j.results); }
      const key = JSON.stringify([j.status, j.current, j.completed, j.cancel_requested, j.saved_files, j.telemetry?.requests]);
      if (key !== lastKey) { lastKey = key; drawStatic(j); }
      if (FINAL.includes(j.status)) {
        if (!finalSeen) {
          finalSeen = true;
          refreshStatus();
          if (!viewer.userPickedTab()) viewer.setTab('findings');
        }
        return false;
      }
      return true;
    }

    function startPolling() {
      poll(life, async () => {
        let j;
        try {
          j = await api(`/api/jobs/${id}?since=${since}&rv=${rv}`);
        } catch (err) {
          if (err.status === 404) {
            kids(app, el('div', { class: 'page' }, pageHead({ crumb: [el('a', { href: '#/scans' }, 'Pemindaian')], title: 'Scan tidak ditemukan' }),
              empty('Scan ini tidak ada di memori server', 'Server mungkin sudah di-restart. Riwayat & laporan tetap tersedia di menu Monitoring dan Laporan.'),
              el('div', {}, linkBtn('Buka Laporan', '#/reports', { kind: 'primary' }))));
          }
          throw err;
        }
        if (!life.alive) return false;
        return applyJobUpdate(j);
      }, 1000);
    }

    if (typeof EventSource !== 'undefined') {
      let fellBack = false;
      const es = new EventSource(withToken(`/api/jobs/${id}/stream?since=0`));
      life.on(() => es.close());
      es.addEventListener('update', (ev) => {
        if (!life.alive) { es.close(); return; }
        try {
          const j = JSON.parse(ev.data);
          if (applyJobUpdate(j) === false) es.close();
        } catch { /* ignore */ }
      });
      es.addEventListener('done', () => es.close());
      es.onerror = () => {
        es.close();
        if (life.alive && !finalSeen && !fellBack) {
          fellBack = true;
          startPolling();
        }
      };
    } else {
      startPolling();
    }
  }

  // ================================================================== Console
  function ConsoleView() {
    const MAX = 5000;
    const out = el('div', { class: 'console', role: 'log', 'aria-label': 'Output konsol scan', tabindex: 0 });
    const lines = [];
    let auto = true;
    const ansi = AnsiState();
    const counter = el('span', { class: 'muted small' }, '0 baris');
    const node = el('div', { class: 'console-wrap' },
      el('div', { class: 'console-bar' },
        el('span', { class: 'title' }, 'Output modul (live)', counter),
        el('label', { class: 'checkline small' }, el('input', { type: 'checkbox', checked: true, onchange: (e) => { auto = e.target.checked; if (auto) out.scrollTop = out.scrollHeight; } }), 'Auto-scroll'),
        btn('Salin', { size: 'sm', ico: 'copy', onclick: () => copyText(lines.map(stripAnsi).join('\n')) }),
        btn('Unduh .log', { size: 'sm', ico: 'download', onclick: () => downloadBlob('web-sentinel-scan.log', lines.map(stripAnsi).join('\n'), 'text/plain') })),
      out);
    function push(newLines) {
      if (!newLines.length) return;
      const frag = document.createDocumentFragment();
      for (const l of newLines) {
        lines.push(l);
        frag.append(el('div', { class: 'line' }, ansi.render(l)));
      }
      out.append(frag);
      while (out.childElementCount > MAX) out.firstElementChild.remove();
      if (lines.length > MAX) lines.splice(0, lines.length - MAX);
      counter.textContent = `${lines.length} baris`;
      if (auto) out.scrollTop = out.scrollHeight;
    }
    return { node, push };
  }

  const stripAnsi = (s) => String(s).replace(/\x1b\[[0-9;]*[A-Za-z]/g, '');

  function AnsiState() {
    const COLORS = { 30: 'a-white', 31: 'a-red', 32: 'a-green', 33: 'a-yellow', 34: 'a-blue', 35: 'a-magenta', 36: 'a-cyan', 37: 'a-white',
      90: 'a-dim', 91: 'a-red', 92: 'a-green', 93: 'a-yellow', 94: 'a-blue', 95: 'a-magenta', 96: 'a-cyan', 97: 'a-white' };
    const BGS = { 41: 'a-bgred', 42: 'a-bggreen', 44: 'a-bgblue' };
    let bold = false, dim = false, fg = '', bg = '';
    const cls = () => [bold && 'a-b', dim && 'a-dim', fg, bg].filter(Boolean).join(' ');
    return {
      render(text) {
        const frag = document.createDocumentFragment();
        const re = /\x1b\[([0-9;]*)([A-Za-z])/g;
        let last = 0, m;
        const put = (s) => { if (!s) return; const c = cls(); frag.append(c ? el('span', { class: c }, s) : document.createTextNode(s)); };
        while ((m = re.exec(text))) {
          put(text.slice(last, m.index));
          last = re.lastIndex;
          if (m[2] !== 'm') continue;
          for (const raw of (m[1] || '0').split(';')) {
            const code = Number(raw || 0);
            if (code === 0) { bold = dim = false; fg = bg = ''; } else if (code === 1) bold = true;
            else if (code === 2) dim = true;
            else if (code === 22) bold = dim = false;
            else if (code === 39) fg = '';
            else if (code === 49) bg = '';
            else if (COLORS[code]) fg = COLORS[code];
            else if (BGS[code]) bg = BGS[code];
          }
        }
        put(text.slice(last));
        return frag;
      },
    };
  }

  // ================================================================== Topology graph
  const TOPO_TYPE_LABEL = {
    target: 'Target', host: 'Subdomain / Host', ip: 'IP', service: 'Layanan / Port',
    endpoint: 'Endpoint / API', finding: 'Temuan', group: 'Grup ringkasan',
  };
  const TOPO_LAYER = { target: 0, host: 1, ip: 2, service: 2, endpoint: 2, finding: 3, group: 3 };

  function TopologyPanel(loader) {
    const stage = el('div', { class: 'topology-stage' });
    const detail = el('aside', { class: 'topology-detail', 'aria-label': 'Detail node topology' });
    const summaryLbl = el('span', { class: 'muted small grow' }, 'Memuat peta attack surface…');
    const sevSel = el('select', { 'aria-label': 'Filter severity topology' },
      el('option', { value: '' }, 'Semua severity'),
      ...[...SEVS, 'SECURE'].map((s) => el('option', { value: s }, s)));
    const typeSel = el('select', { 'aria-label': 'Filter tipe node topology' },
      el('option', { value: '' }, 'Semua tipe node'),
      ...Object.entries(TOPO_TYPE_LABEL).map(([v, label]) => el('option', { value: v }, label)));
    const node = el('div', { class: 'card stack topology-card' },
      el('div', { class: 'toolbar topology-toolbar' },
        el('strong', {}, 'Peta Attack Surface'), summaryLbl, sevSel, typeSel,
        btn('−', { size: 'sm', title: 'Perkecil', 'aria-label': 'Perkecil graph', onclick: () => zoom(0.8) }),
        btn('+', { size: 'sm', title: 'Perbesar', 'aria-label': 'Perbesar graph', onclick: () => zoom(1.25) }),
        btn('Reset view', { size: 'sm', onclick: () => { view = { k: 1, x: 0, y: 0 }; draw(); } }),
        btn('Muat ulang', { size: 'sm', ico: 'refresh', onclick: () => refresh(true) })),
      el('div', { class: 'topology-legend' },
        ...Object.entries(TOPO_TYPE_LABEL).map(([v, label]) =>
          el('span', { class: 'topology-legend-item' }, el('span', { class: `topology-swatch type-${v}` }), label)),
        el('span', { class: 'muted small' }, 'Warna = severity terburuk terkait · klik node untuk detail · seret untuk geser')),
      el('div', { class: 'topology-layout' }, stage, detail));

    let data = null;
    let selectedId = null;
    let view = { k: 1, x: 0, y: 0 };
    let loading = false;
    let lastFetch = 0;
    let currentLoader = loader;

    sevSel.addEventListener('change', draw);
    typeSel.addEventListener('change', draw);

    function zoom(factor) {
      view.k = Math.max(0.45, Math.min(2.6, view.k * factor));
      draw();
    }

    async function refresh(force = false) {
      if (!currentLoader || loading) return;
      if (!force && data && Date.now() - lastFetch < 3000) return;
      loading = true;
      try {
        data = await currentLoader();
        lastFetch = Date.now();
        if (selectedId && !(data.nodes || []).some((n) => n.id === selectedId)) selectedId = null;
        draw();
      } catch (err) {
        kids(stage, notice('error', err.message || 'Gagal memuat topology.'));
        kids(detail, empty('Topology tidak tersedia', 'Pastikan scan atau laporan yang dipilih masih ada.'));
      } finally {
        loading = false;
      }
    }

    function visibleGraph() {
      const nodes = data.nodes || [];
      const edges = data.edges || [];
      const byId = new Map(nodes.map((n) => [n.id, n]));
      const parents = new Map();
      edges.forEach((e) => {
        if (!parents.has(e.target)) parents.set(e.target, []);
        parents.get(e.target).push(e.source);
      });
      let visible = new Set(nodes.map((n) => n.id));
      if (sevSel.value || typeSel.value) {
        visible = new Set();
        nodes.forEach((n) => {
          if (sevSel.value && n.severity !== sevSel.value) return;
          if (typeSel.value && n.type !== typeSel.value) return;
          const stack = [n.id];
          while (stack.length) {
            const id = stack.pop();
            if (visible.has(id)) continue;
            visible.add(id);
            (parents.get(id) || []).forEach((p) => stack.push(p));
          }
        });
        const target = nodes.find((n) => n.type === 'target');
        if (target) visible.add(target.id);
      }
      return {
        byId, parents,
        nodes: nodes.filter((n) => visible.has(n.id)),
        edges: edges.filter((e) => visible.has(e.source) && visible.has(e.target)),
      };
    }

    function layout(graph) {
      const layers = [[], [], [], []];
      graph.nodes.forEach((n) => layers[TOPO_LAYER[n.type] ?? 2].push(n));
      const order = new Map();
      layers.forEach((layer, li) => {
        layer.sort((a, b) => {
          const pa = Math.min(...(graph.parents.get(a.id) || []).map((p) => order.get(p) ?? 999), 999);
          const pb = Math.min(...(graph.parents.get(b.id) || []).map((p) => order.get(p) ?? 999), 999);
          return pa - pb || (SEV_RANK[a.severity] ?? 9) - (SEV_RANK[b.severity] ?? 9)
            || a.label.localeCompare(b.label);
        });
        layer.forEach((n, i) => order.set(n.id, li * 10000 + i));
      });
      const maxLayer = Math.max(1, ...layers.map((l) => l.length));
      const size = Math.max(680, Math.min(1400, maxLayer * 58));
      const center = size / 2;
      const radii = [0, size * 0.19, size * 0.345, size * 0.455];
      const pos = new Map();
      layers.forEach((layer, li) => {
        layer.forEach((n, i) => {
          if (li === 0) { pos.set(n.id, [center, center]); return; }
          const angle = -Math.PI / 2 + (i / Math.max(1, layer.length)) * Math.PI * 2
            + (li % 2 ? 0.18 : 0);
          pos.set(n.id, [center + Math.cos(angle) * radii[li], center + Math.sin(angle) * radii[li]]);
        });
      });
      return { size, pos };
    }

    function nodeRadius(n) {
      const base = { target: 27, host: 17, ip: 14, service: 13, endpoint: 12, finding: 12, group: 16 }[n.type] || 12;
      return base + (n.severity === 'CRITICAL' ? 4 : n.severity === 'HIGH' ? 2 : 0);
    }

    function drawDetail(graph) {
      const selected = selectedId ? graph.byId.get(selectedId) : null;
      if (!selected) {
        const s = data.summary || {};
        kids(detail,
          el('h3', {}, 'Detail node'),
          el('p', { class: 'muted small' }, 'Klik node pada graph untuk melihat tipe, severity, dan temuan terkaitnya.'),
          stats([
            ['Node', s.node_count ?? (data.nodes || []).length],
            ['Relasi', s.edge_count ?? (data.edges || []).length],
            ['Temuan', s.finding_total ?? 0],
          ]),
          s.truncated && Object.keys(s.truncated).length
            ? notice('info', `Graph dibatasi ${s.max_nodes} node agar tetap terbaca. Node selebihnya diringkas sebagai grup "+N lainnya".`)
            : null);
        return;
      }
      const neighbors = [];
      (data.edges || []).forEach((e) => {
        if (e.source === selected.id && graph.byId.has(e.target)) neighbors.push([e.relation, graph.byId.get(e.target)]);
        if (e.target === selected.id && graph.byId.has(e.source)) neighbors.push([e.relation, graph.byId.get(e.source)]);
      });
      const detailRows = Object.entries(selected.detail || {})
        .filter(([, v]) => v !== '' && v != null)
        .map(([k, v]) => [k.replace(/_/g, ' '), mono(String(v))]);
      kids(detail,
        el('div', { class: 'chips' },
          el('span', { class: 'chip' }, TOPO_TYPE_LABEL[selected.type] || selected.type),
          sevBadge(selected.severity)),
        el('h3', { class: 'topology-detail-title' }, selected.label),
        stats([['Temuan terkait', selected.finding_count || 0], ['Relasi', neighbors.length]]),
        detailRows.length ? dataTable(['Properti', 'Nilai'], detailRows) : null,
        section('Temuan terkait', (selected.findings || []).length,
          (selected.findings || []).length
            ? el('div', { class: 'stack topology-findings' }, selected.findings.map((f) =>
              el('div', { class: 'topology-finding' }, sevBadge(f.severity),
                el('div', {}, el('strong', {}, f.title),
                  el('div', { class: 'muted small' }, [f.module, f.location].filter(Boolean).join(' · '))))))
            : el('span', { class: 'muted small' }, 'Tidak ada temuan langsung pada node ini.')),
        neighbors.length ? section('Node terhubung', neighbors.length,
          el('div', { class: 'chips' }, neighbors.slice(0, 40).map(([, n]) =>
            btn(n.label, { size: 'sm', title: TOPO_TYPE_LABEL[n.type] || n.type,
              onclick: () => { selectedId = n.id; draw(); } })))) : null);
    }

    function draw() {
      if (!data) { kids(stage, el('div', { class: 'skeleton' })); return; }
      const s = data.summary || {};
      summaryLbl.textContent = `${data.target || ''} · ${s.node_count ?? 0} node · ${s.edge_count ?? 0} relasi · ${s.finding_total ?? 0} temuan`;
      if (!s.has_data) {
        kids(stage, empty('Belum ada data topology',
          'Jalankan scan dulu (subdomain, port, crawler, atau API) supaya peta attack surface bisa digambar dari hasil nyata.'));
        kids(detail, el('h3', {}, 'Detail node'),
          el('p', { class: 'muted small' }, 'Belum ada host, endpoint, layanan, atau temuan untuk ditampilkan.'),
          linkBtn('Scan Baru', '#/new', { kind: 'primary', ico: 'plus' }));
        return;
      }
      const graph = visibleGraph();
      if (!graph.nodes.length) {
        kids(stage, empty('Tidak ada node yang cocok dengan filter', 'Longgarkan filter severity atau tipe node.'));
        drawDetail(graph);
        return;
      }
      const { size, pos } = layout(graph);
      const NS = 'http://www.w3.org/2000/svg';
      const svg = document.createElementNS(NS, 'svg');
      svg.setAttribute('viewBox', `0 0 ${size} ${size}`);
      svg.setAttribute('class', 'topology-svg');
      svg.setAttribute('role', 'img');
      svg.setAttribute('aria-label', `Peta attack surface ${data.target || ''}: ${graph.nodes.length} node`);
      const root = document.createElementNS(NS, 'g');
      root.setAttribute('transform', `translate(${view.x} ${view.y}) scale(${view.k})`);
      svg.append(root);
      const mk = (tag, attrs, text) => {
        const n = document.createElementNS(NS, tag);
        Object.entries(attrs || {}).forEach(([k, v]) => n.setAttribute(k, String(v)));
        if (text != null) n.textContent = text;
        return n;
      };
      const neighborIds = new Set();
      if (selectedId) {
        neighborIds.add(selectedId);
        graph.edges.forEach((e) => {
          if (e.source === selectedId) neighborIds.add(e.target);
          if (e.target === selectedId) neighborIds.add(e.source);
        });
      }
      graph.edges.forEach((e) => {
        const [x1, y1] = pos.get(e.source);
        const [x2, y2] = pos.get(e.target);
        const dim = selectedId && !(neighborIds.has(e.source) && neighborIds.has(e.target));
        root.append(mk('line', {
          x1, y1, x2, y2,
          class: `topology-edge rel-${e.relation}${dim ? ' dim' : ''}`,
        }));
      });
      graph.nodes.forEach((n) => {
        const [x, y] = pos.get(n.id);
        const r = nodeRadius(n);
        const dim = selectedId && !neighborIds.has(n.id);
        const g = mk('g', {
          class: `topology-node type-${n.type} sev-${n.severity}${n.id === selectedId ? ' selected' : ''}${dim ? ' dim' : ''}`,
          tabindex: '0', role: 'button',
          'aria-label': `${TOPO_TYPE_LABEL[n.type] || n.type} ${n.label}, severity ${n.severity}, ${n.finding_count || 0} temuan`,
        });
        const title = mk('title', {}, `${n.label}\n${TOPO_TYPE_LABEL[n.type] || n.type} · ${n.severity} · ${n.finding_count || 0} temuan terkait`);
        g.append(title);
        if (n.type === 'finding') {
          g.append(mk('polygon', { points: `${x},${y - r} ${x + r},${y} ${x},${y + r} ${x - r},${y}`, class: 'topology-shape' }));
        } else if (n.type === 'service' || n.type === 'endpoint') {
          g.append(mk('rect', { x: x - r, y: y - r * 0.78, width: r * 2, height: r * 1.56, rx: 5, class: 'topology-shape' }));
        } else {
          g.append(mk('circle', { cx: x, cy: y, r, class: 'topology-shape' }));
        }
        if (n.finding_count) {
          g.append(mk('text', { x, y: y + 4, class: 'topology-count' }, String(n.finding_count)));
        }
        const label = n.label.length > 26 ? `${n.label.slice(0, 25)}…` : n.label;
        g.append(mk('text', { x, y: y + r + 14, class: 'topology-label' }, label));
        const pick = () => { selectedId = selectedId === n.id ? null : n.id; draw(); };
        g.addEventListener('click', (ev) => { ev.stopPropagation(); pick(); });
        g.addEventListener('keydown', (ev) => {
          if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); pick(); }
        });
        root.append(g);
      });
      let drag = null;
      svg.addEventListener('pointerdown', (ev) => {
        drag = { x: ev.clientX, y: ev.clientY, vx: view.x, vy: view.y };
        svg.setPointerCapture(ev.pointerId);
      });
      svg.addEventListener('pointermove', (ev) => {
        if (!drag) return;
        const rect = svg.getBoundingClientRect();
        const scale = size / Math.max(1, rect.width);
        view.x = drag.vx + (ev.clientX - drag.x) * scale;
        view.y = drag.vy + (ev.clientY - drag.y) * scale;
        root.setAttribute('transform', `translate(${view.x} ${view.y}) scale(${view.k})`);
      });
      const endDrag = () => { drag = null; };
      svg.addEventListener('pointerup', endDrag);
      svg.addEventListener('pointercancel', endDrag);
      kids(stage, svg);
      drawDetail(graph);
    }

    kids(stage, el('div', { class: 'skeleton' }));
    return {
      node,
      refresh,
      setLoader(next) { currentLoader = next; data = null; selectedId = null; view = { k: 1, x: 0, y: 0 }; refresh(true); },
    };
  }

  function viewTopology(_m, life) {
    const panel = TopologyPanel(null);
    const sourceSel = el('select', { class: 'grow', 'aria-label': 'Pilih scan atau laporan untuk topology' },
      el('option', { value: '' }, 'Memuat daftar scan & laporan…'));
    app.append(el('div', { class: 'page' },
      pageHead({
        title: 'Attack Surface Topology',
        sub: 'Peta interaktif target, subdomain, IP, layanan, endpoint/API, dan temuan dari hasil scan yang sudah ada.',
        actions: [linkBtn('Scan Baru', '#/new', { kind: 'primary', ico: 'plus' })],
      }),
      el('div', { class: 'toolbar' }, el('span', { class: 'field-label' }, 'Sumber data'), sourceSel),
      panel.node));

    const loaders = new Map();
    sourceSel.addEventListener('change', () => {
      const loader = loaders.get(sourceSel.value);
      if (loader) panel.setLoader(loader);
    });
    (async () => {
      try {
        const [jobsRes, repRes] = await Promise.all([
          api('/api/jobs').catch(() => ({ jobs: [] })),
          api('/api/reports').catch(() => ({ reports: [] })),
        ]);
        if (!life.alive) return;
        const options = [];
        (jobsRes.jobs || []).forEach((j) => {
          const value = `job:${j.id}`;
          loaders.set(value, () => api(`/api/jobs/${j.id}/topology`));
          options.push(el('option', { value }, `Scan · ${j.domain || j.target} · ${STATUS_LABEL[j.status] || j.status}`));
        });
        (repRes.reports || []).filter((r) => r.files && r.files.json).forEach((r) => {
          const value = `report:${r.files.json}`;
          loaders.set(value, () => api(`/api/reports/${encodeURIComponent(r.files.json)}/topology`));
          options.push(el('option', { value }, `Laporan · ${r.target || r.base} · ${r.scan_time || r.base}`));
        });
        if (!options.length) {
          kids(sourceSel, el('option', { value: '' }, 'Belum ada scan atau laporan'));
          panel.setLoader(async () => ({
            target: '', nodes: [], edges: [],
            summary: { has_data: false, node_count: 0, edge_count: 0, finding_total: 0 },
          }));
          return;
        }
        kids(sourceSel, ...options);
        sourceSel.value = options[0].value;
        panel.setLoader(loaders.get(sourceSel.value));
      } catch (err) {
        if (life.alive) kids(sourceSel, el('option', { value: '' }, err.message || 'Gagal memuat sumber data'));
      }
    })();
  }

  // ================================================================== Results viewer
  function ResultsViewer({ extraTabs = [], initialTab = 'findings', route = null, topologyLoader = null } = {}) {
    const wantTab = route && route.params.get('tab');
    const validTabs = ['findings', 'modules', ...(topologyLoader ? ['topology'] : []), 'json', ...extraTabs.map((t) => t.id)];
    if (wantTab && validTabs.includes(wantTab)) initialTab = wantTab;
    const S = {
      results: { modules: {}, findings: [], counts: {} },
      progress: null,
      tab: initialTab,
      userTab: !!(wantTab && validTabs.includes(wantTab)),
      modKey: (route && route.params.get('m')) || null,
      sync: syncUrl,
      f: { sevs: new Set(), module: '', q: '', sortKey: 'severity', sortDir: 1 },
    };
    const covBox = el('div', { class: 'stack', hidden: true });
    const sevCards = el('div', { class: 'sev-cards' });
    const compBar = el('div', { class: 'chips' });
    const profBox = el('details', { class: 'advanced', hidden: true });
    const tabsBar = el('div', { class: 'tabs', role: 'tablist' });
    const host = el('div', { class: 'tab-panel', role: 'tabpanel' });
    const node = el('div', { class: 'stack' }, covBox, sevCards, compBar, profBox, el('div', {}, tabsBar, host));

    const panels = { findings: FindingsPanel(S, () => drawSevCards(), openModule), modules: ModulesPanel(S), json: JsonPanel(S) };
    if (topologyLoader) panels.topology = TopologyPanel(topologyLoader);
    for (const t of extraTabs) panels[t.id] = { node: t.node, refresh() {} };
    const tabDefs = [{ id: 'findings', label: 'Temuan' }, { id: 'modules', label: 'Hasil Modul' }, ...(topologyLoader ? [{ id: 'topology', label: 'Topologi' }] : []), ...extraTabs, { id: 'json', label: 'JSON' }];
    const tabBtns = {};
    for (const t of tabDefs) {
      const count = el('span', { class: 'count', hidden: true });
      const b = el('button', { type: 'button', role: 'tab', onclick: () => { S.userTab = true; setTab(t.id); } }, t.label, count);
      b._count = count;
      tabBtns[t.id] = b;
      tabsBar.append(b);
    }

    function drawSevCards() {
      const c = S.results.counts || {};
      kids(sevCards, ...SEVS.map((s) => el('button', {
        type: 'button', class: `sev-card c-${s} ${S.f.sevs.size === 1 && S.f.sevs.has(s) ? 'active' : ''}`,
        title: `Tampilkan temuan ${s}`,
        onclick: () => {
          S.f.sevs = S.f.sevs.size === 1 && S.f.sevs.has(s) ? new Set() : new Set([s]);
          S.userTab = true;
          setTab('findings');
          drawSevCards();
        },
      }, el('div', { class: `num ${c[s] ? '' : 'zero'}` }, c[s] || 0), el('div', { class: 'lbl' }, s))));
    }

    function openModule(key) { S.modKey = key; S.userTab = true; setTab('modules'); }

    function setTab(id) {
      if (!panels[id]) return;
      S.tab = id;
      for (const [k, b] of Object.entries(tabBtns)) {
        b.classList.toggle('active', k === id);
        b.setAttribute('aria-selected', String(k === id));
      }
      kids(host, panels[id].node);
      panels[id].refresh();
      syncUrl();
    }

    /** Mirror the active tab/module into the URL so back, refresh and bookmarks land on the same view. */
    function syncUrl() {
      if (!route) return;
      const q = new URLSearchParams({ tab: S.tab });
      if (S.tab === 'modules' && S.modKey) q.set('m', S.modKey);
      history.replaceState(null, '', `${route.path}?${q}`);
    }

    function updateCounts() {
      const fc = S.results.findings.length;
      tabBtns.findings._count.textContent = fc;
      tabBtns.findings._count.hidden = false;
      const mc = Object.keys(S.results.modules).length;
      tabBtns.modules._count.textContent = mc;
      tabBtns.modules._count.hidden = !mc;
    }

    setTab(initialTab);
    drawSevCards();
    updateCounts();

    return {
      node,
      setTab,
      setTabIndex(i) { const t = tabDefs[i]; if (t) { S.userTab = true; setTab(t.id); } },
      userPickedTab: () => S.userTab,
      openModule,
      update(results) {
        S.results = {
          modules: results.modules || {},
          findings: results.findings || [],
          counts: results.counts || {},
          compliance: results.compliance || {},
          profiling: results.profiling || {},
          coverage: results.coverage || {},
        };
        const cov = S.results.coverage || {};
        if (cov.status === 'DEGRADED' || cov.status === 'BLOCKED') {
          const warnTxt = Array.isArray(cov.warnings) && cov.warnings.length ? ` — ${cov.warnings[0]}` : '';
          kids(covBox, notice(
            cov.status === 'BLOCKED' ? 'error' : 'warn',
            `Cakupan Scan ${cov.status} (${cov.coverage_score ?? 0}/100): ${cov.summary || ''}${warnTxt}`,
          ));
          covBox.hidden = false;
        } else {
          kids(covBox);
          covBox.hidden = true;
        }
        drawSevCards();
        const owasp = Object.entries(S.results.compliance?.owasp_top10 || {});
        const asvs = Object.entries(S.results.compliance?.asvs || {});
        if (owasp.length || asvs.length) {
          kids(compBar,
            ...owasp.slice(0, 6).map(([k, n]) => el('span', { class: 'chip warn' }, `${k}: ${n}`)),
            ...asvs.slice(0, 6).map(([k, n]) => el('span', { class: 'chip' }, `ASVS ${k}: ${n}`)));
          compBar.hidden = false;
        } else {
          kids(compBar);
          compBar.hidden = true;
        }
        const prof = S.results.profiling || {};
        if (Array.isArray(prof.stages) && prof.stages.length) {
          const rows = prof.stages.map((st) => [
            st.label || st.id || '-',
            `${st.wall_s ?? 0}s (${st.pct_wall ?? 0}%)`,
            String(st.requests ?? 0),
            String(st.rps ?? 0),
            `${st.errors ?? 0}/${st.throttled ?? 0}`,
            el('code', {}, st.transport || 'stdlib-h1'),
          ]);
          const hintsList = (prof.recommendations || []).map((r) => notice('warn', r));
          kids(profBox,
            el('summary', {},
              `Profil Performa Scan — ${prof.total_wall_s ?? 0}s · ${prof.total_requests ?? 0} req (${prof.overall_rps ?? 0} req/s)`),
            el('div', { class: 'advanced-body stack' },
              table(['Tahap / Modul', 'Durasi', 'Req', 'Req/s', 'Err/429', 'Transport'], rows),
              ...hintsList));
          profBox.hidden = false;
        } else {
          kids(profBox);
          profBox.hidden = true;
        }
        updateCounts();
        if (S.tab !== 'console') panels[S.tab].refresh();
      },
      setProgress(p) {
        const key = JSON.stringify(p);
        if (key === S._pkey) return;
        S._pkey = key;
        S.progress = p;
        if (S.tab === 'modules') panels.modules.refresh();
      },
    };
  }

  async function exportIgnoreFromUi() {
    try {
      const data = await api('/api/triage/export-ignore');
      const count = Array.isArray(data?.ignore) ? data.ignore.length : 0;
      downloadBlob('.websentinel-ignore.json', JSON.stringify(data, null, 2));
      toast(
        count
          ? `Diekspor ${count} aturan triage ke .websentinel-ignore.json`
          : 'Diekspor .websentinel-ignore.json (belum ada item FP/Accepted Risk)',
        'ok',
      );
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  // ---- Findings tab
  function FindingsPanel(S, onFilterChange, openModule) {
    const chipsBar = el('div', { class: 'chips' });
    const modSel = el('select', { 'aria-label': 'Filter modul', onchange: (e) => { S.f.module = e.target.value; drawTable(); } });
    let hideSuppressed = false;
    const hideSupCb = el('input', { type: 'checkbox', onchange: (e) => { hideSuppressed = e.target.checked; drawTable(); } });
    const search = el('input', { type: 'search', class: 'grow', placeholder: 'Cari judul, lokasi, detail…', 'aria-label': 'Cari temuan', 'data-search': '', oninput: (e) => { S.f.q = e.target.value.trim().toLowerCase(); drawTable(); } });
    const info = el('span', { class: 'muted small' });
    const tableHost = el('div');
    const node = el('div', {}, el('div', { class: 'toolbar' }, chipsBar, modSel,
      el('label', { class: 'checkline small' }, hideSupCb, 'Sembunyikan FP/Accepted'), search,
      btn('Ekspor Ignore', { size: 'sm', ico: 'download', title: 'Unduh .websentinel-ignore.json dari status Triage SQLite', onclick: exportIgnoreFromUi }),
      info), tableHost);
    const cols = [['severity', 'Severity'], ['title', 'Temuan'], ['module', 'Modul'], ['owasp', 'OWASP / CWE'], ['location', 'Lokasi'], ['detail', 'Detail & Perbaikan'], ['triage_status', 'Triage']];

    function drawChips() {
      const counts = S.results.counts || {};
      kids(chipsBar, 
        el('button', { type: 'button', class: `chip-toggle ${S.f.sevs.size ? '' : 'active'}`, onclick: () => { S.f.sevs = new Set(); drawTable(); onFilterChange(); } }, 'Semua', el('span', { class: 'n' }, S.results.findings.length)),
        ...SEVS.map((s) => el('button', {
          type: 'button', class: `chip-toggle c-${s} ${S.f.sevs.has(s) ? 'active' : ''}`, disabled: !counts[s] && !S.f.sevs.has(s),
          'aria-pressed': String(S.f.sevs.has(s)),
          onclick: () => { S.f.sevs.has(s) ? S.f.sevs.delete(s) : S.f.sevs.add(s); drawTable(); onFilterChange(); },
        }, s, el('span', { class: 'n' }, counts[s] || 0))));
    }

    function drawTable() {
      drawChips();
      const all = S.results.findings;
      if (!all.length) {
        info.textContent = '';
        const ran = Object.keys(S.results.modules).length;
        kids(tableHost, ran
          ? empty('Tidak ada temuan keamanan', 'Modul yang sudah berjalan tidak menandai masalah apa pun. Cek tab Hasil Modul untuk detail.', true)
          : empty('Belum ada hasil', 'Temuan akan muncul di sini setelah modul selesai dijalankan.'));
        return;
      }
      const { sevs, module, q, sortKey, sortDir } = S.f;
      let rows = all.filter((f) => (!sevs.size || sevs.has(f.severity)) && (!module || f.module === module) &&
        (!hideSuppressed || !['false_positive', 'accepted_risk'].includes(f.triage_status || 'open')) &&
        (!q || `${f.title} ${f.location} ${f.detail} ${f.module}`.toLowerCase().includes(q)));
      rows = rows.slice().sort((a, b) => {
        const r = sortKey === 'severity'
          ? (SEV_RANK[a.severity] ?? 9) - (SEV_RANK[b.severity] ?? 9)
          : String(a[sortKey] || '').localeCompare(String(b[sortKey] || ''));
        return r * sortDir;
      });
      info.textContent = rows.length === all.length ? `${all.length} temuan` : `${rows.length} dari ${all.length} temuan`;
      const head = el('tr', {}, cols.map(([k, label]) => el('th', {
        class: 'sortable', 'aria-sort': sortKey === k ? (sortDir > 0 ? 'ascending' : 'descending') : 'none',
        onclick: () => { if (S.f.sortKey === k) S.f.sortDir *= -1; else { S.f.sortKey = k; S.f.sortDir = 1; } drawTable(); },
      }, label, sortKey === k ? el('span', { class: 'arrow' }, sortDir > 0 ? '▲' : '▼') : null)));
      const TRIAGE_OPTS = [['open', 'Open'], ['false_positive', 'False Positive'], ['accepted_risk', 'Accepted Risk'], ['fixed', 'Fixed']];
      const body = rows.map((f) => {
        const st = f.triage_status || 'open';
        const isSup = st === 'false_positive' || st === 'accepted_risk';
        const sel = f.fingerprint ? el('select', {
          class: 'triage-sel', 'aria-label': 'Status triage',
          onchange: async (e) => {
            const nextStatus = e.target.value;
            try {
              await api('/api/triage', { method: 'POST', body: { fingerprint: f.fingerprint, status: nextStatus, target: f.location || '' } });
              f.triage_status = nextStatus;
              f.suppressed = nextStatus === 'false_positive' || nextStatus === 'accepted_risk';
              toast(`Triage diperbarui: ${nextStatus}`, 'ok');
              drawTable();
            } catch (err) { toast(err.message, 'error'); e.target.value = st; }
          },
        }, ...TRIAGE_OPTS.map(([v, lbl]) => el('option', { value: v, selected: st === v }, lbl))) : el('span', { class: 'muted small' }, '—');
        return el('tr', { class: isSup ? 'suppressed-row' : '' },
          el('td', {}, sevBadge(f.severity)),
          el('td', {},
            el('button', {
              type: 'button', class: 'finding-link', title: 'Buka Inspektor Temuan',
              onclick: () => openFindingDrawer(f, { onUpdate: drawTable, openModule }),
            }, f.title),
            (Array.isArray(f.corroborated_by) && f.corroborated_by.length)
              ? el('div', { class: 'chips mt-xs' },
                  ...f.corroborated_by.map((m) => el('span', { class: 'chip good' }, `✓ +${m}`)))
              : null,
            (Number(f.affected_count) > 1)
              ? el('div', { class: 'chips mt-xs' },
                  el('span', { class: 'chip warn' }, `×${f.affected_count} lokasi (root-cause)`))
              : null),
          el('td', { class: 'nowrap' }, el('button', { type: 'button', class: 'link-btn', title: 'Buka hasil modul', onclick: () => openModule(f.module) }, f.module)),
          el('td', { class: 'nowrap' }, refCell(f)),
          el('td', { class: 'loc' }, copyable(f.location)),
          el('td', { class: 'wrap' }, detailCell(f)),
          el('td', { class: 'nowrap' }, sel));
      });
      kids(tableHost, el('div', { class: 'table-wrap' }, el('table', { class: 'data' }, el('thead', {}, head),
        el('tbody', {}, body.length ? body : el('tr', {}, el('td', { colspan: 7, class: 'muted' }, 'Tidak ada temuan yang cocok dengan filter.'))))));
    }

    function refresh() {
      const mods = [...new Set(S.results.findings.map((f) => f.module))];
      if (S.f.module && !mods.includes(S.f.module)) S.f.module = '';
      kids(modSel, el('option', { value: '' }, 'Semua modul'), ...mods.map((m) => el('option', { value: m, selected: m === S.f.module }, m)));
      modSel.hidden = mods.length < 2;
      drawTable();
    }
    return { node, refresh };
  }

  // ---- Modules tab
  function ModulesPanel(S) {
    const nav = el('nav', { class: 'module-nav', 'aria-label': 'Daftar modul' });
    const panel = el('div', { class: 'module-panel' });
    const node = el('div', { class: 'module-layout' }, nav, panel);

    function refresh() {
      const meta = state.meta.modules;
      const results = S.results.modules;
      const p = S.progress;
      const planned = p ? p.modules.map((id) => modById(id)) : meta.filter((m) => m.key in results);
      // Include unknown keys (e.g. reports from future versions)
      const extra = Object.keys(results).filter((k) => !modByKey(k)).map((k) => ({ id: '·', key: k, name: k, short: k, desc: '' }));
      const list = [...planned, ...extra];
      if (!list.length) { kids(nav, ); kids(panel, empty('Belum ada hasil modul')); return; }
      if (!S.modKey || !list.some((m) => m.key === S.modKey)) {
        S.modKey = (list.find((m) => m.key in results) || list[0]).key;
      }
      const fcount = {};
      for (const f of S.results.findings) fcount[f.module] = (fcount[f.module] || 0) + 1;

      kids(nav, ...list.map((m) => {
        const has = m.key in results;
        let pill = null;
        if (has) {
          const n = fcount[m.key] || 0;
          pill = n ? el('span', { class: 'pill alert', title: `${n} temuan` }, n) : el('span', { class: 'pill', title: 'Ringkasan' }, primaryCount(m.key, results[m.key]));
        } else if (p) {
          pill = el('span', { class: 'pill' }, p.current === m.id ? '…' : FINAL.includes(p.status) ? '–' : '◷');
        }
        return el('button', { type: 'button', class: S.modKey === m.key ? 'active' : '', disabled: !has && p?.current !== m.id, onclick: () => { S.modKey = m.key; refresh(); S.sync(); } },
          el('span', { class: 'num' }, m.id), el('span', { class: 'label', title: m.name }, m.short), pill);
      }));

      const m = list.find((x) => x.key === S.modKey);
      const data = results[m.key];
      const failed = p && p.failed && p.failed[m.id];
      const headerNode = el('header', {}, el('h2', {}, m.name), m.desc ? el('p', {}, m.desc) : null);
      if (data === undefined) {
        kids(panel, headerNode, p && p.current === m.id ? empty('Modul sedang berjalan…', 'Pantau progresnya di tab Konsol.') : empty('Modul belum dijalankan'));
        return;
      }
      let body;
      try {
        body = data && data.error
          ? [notice('error', el('strong', {}, 'Modul mengembalikan error: '), String(data.error)), (RENDER[m.key] || renderGeneric)(data)]
          : (RENDER[m.key] || renderGeneric)(data || {});
      } catch (e) {
        body = [notice('warn', 'Tidak bisa merender hasil modul ini secara visual; menampilkan data mentah.'), renderGeneric(data)];
      }
      kids(panel, headerNode,
        failed ? notice('error', el('strong', {}, 'Modul gagal: '), failed) : null,
        ...[body].flat().filter(Boolean),
        el('details', { class: 'advanced' }, el('summary', {}, 'Data mentah (JSON)'), el('div', { class: 'advanced-body' }, el('pre', { class: 'json' }, JSON.stringify(data, null, 2)))));
    }
    return { node, refresh };
  }

  function primaryCount(key, d) {
    if (!d || typeof d !== 'object') return '·';
    const map = {
      'Subdomain Enumeration': d.total_active, 'Live Web Prober': d.live_count, 'Port Scanner': d.total_open,
      'Security Headers & Tech': (d.detected_technologies || []).length,
      'Web Crawler': d.total_endpoints, 'Directory Fuzzer': d.found_count, 'Misconfiguration Audit': '✓',
      'Template Vulnerability Audit': d.vulnerabilities_found, 'Threat Intelligence & CVE Hunter': d.cve_count, 'DAST Injection Audit': d.total_vulnerabilities,
      'TLS/SSL Audit': (d.findings || []).length, 'DNS & Email Security': (d.findings || []).length,
      'API Security Audit': (d.specs_found || []).length + (d.graphql_endpoints || []).length + (d.websockets_audited || 0),
      'Authentication & Access Control': (d.findings || []).length,
      'SPA Crawler': d.pages_rendered,
    };
    const v = map[key];
    return v == null ? '·' : v;
  }

  // ---- JSON tab
  function JsonPanel(S) {
    const pre = el('pre', { class: 'json' });
    const node = el('div', { class: 'stack' },
      el('div', { class: 'toolbar' },
        el('span', { class: 'muted small grow' }, 'Data mentah hasil seluruh modul (format sama dengan laporan .json).'),
        btn('Salin', { size: 'sm', ico: 'copy', onclick: () => copyText(pre.textContent) }),
        btn('Unduh', { size: 'sm', ico: 'download', onclick: () => downloadBlob('web-sentinel-results.json', pre.textContent) })),
      pre);
    return { node, refresh() { pre.textContent = JSON.stringify({ modules: S.results.modules, findings: S.results.findings, severity_counts: S.results.counts }, null, 2); } };
  }

  // ================================================================== Module renderers
  const RENDER = {
    'Subdomain Enumeration'(d) {
      const subs = (d.subdomains || []).map((s) => { const m = /^(.*?) \((.*)\)$/.exec(s); return m ? [m[1], m[2]] : [s, '']; });
      const wc = d.wildcard_ips || [];
      const urls = d.historical_urls || [];
      return [
        stats([['Subdomain aktif', d.total_active ?? subs.length], ['Wildcard IP', wc.length, wc.length ? 'warn' : null],
          ['URL historis (Wayback)', urls.length]]),
        wc.length ? notice('warn', `Wildcard DNS terdeteksi (${wc.join(', ')}). Subdomain yang me-resolve ke IP ini sudah disaring.`) : null,
        section('Subdomain', subs.length, subs.length
          ? dataTable(['Subdomain', 'IP'], subs.map(([h, ip]) => [copyable(h), mono(ip)]), { filter: true, placeholder: 'Filter subdomain / IP…' })
          : empty('Tidak ada subdomain aktif ditemukan')),
        urls.length ? section('URL historis dengan parameter (umpan DAST)', urls.length, listBox(urls, { placeholder: 'Filter URL…' })) : null,
      ];
    },

    'Live Web Prober'(d) {
      const svcs = d.live_services || [];
      const highPri = svcs.filter((s) => Number(s.priority_score || 0) >= 40).length;
      const cls = (c) => (c >= 500 ? 'bad' : c === 401 || c === 403 ? 'warn' : c >= 200 && c < 300 ? 'good' : '');
      return [
        stats([
          ['Host di-probe', d.hosts_probed ?? svcs.length],
          ['Service Hidup', d.live_count ?? svcs.length, svcs.length ? 'good' : null],
          ['Prioritas Tinggi (≥40)', highPri, highPri ? 'warn' : null],
        ]),
        section('Live HTTP/HTTPS Services (Priority Ranked)', svcs.length, svcs.length
          ? dataTable(
            ['Status', 'URL', 'Title', 'Tech / Server', 'Score', 'Tags'],
            svcs.map((s) => [
              el('span', { class: `chip ${cls(Number(s.status))}` }, s.status ?? '-'),
              extLink(s.url),
              s.title || '-',
              (Array.isArray(s.tech) && s.tech.length ? s.tech.join(', ') : (s.server || '-')),
              el('strong', { class: 'mono' }, String(s.priority_score ?? 0)),
              Array.isArray(s.tags) && s.tags.length ? chips(s.tags, 'warn') : el('span', { class: 'muted small' }, '-'),
            ]),
            { filter: true, placeholder: 'Filter URL, title, tech, tags…' },
          )
          : empty('Tidak ada service HTTP/HTTPS hidup terdeteksi')),
      ];
    },

    'Subdomain Deep Scan'(d) {
      const fs = d.findings || [];
      return [
        stats([['Host dipindai', d.total_hosts ?? (d.hosts_scanned || []).length],
          ['Temuan', d.total_findings ?? fs.length, fs.length ? 'bad' : 'good']]),
        section('Host yang dipindai', (d.hosts_scanned || []).length, chips(d.hosts_scanned)),
        section('Temuan per subdomain', fs.length, fs.length
          ? dataTable(['Severity', 'Host', 'Temuan', 'Lokasi'], fs.map((f) => [sevBadge(f.severity),
            el('strong', { class: 'mono' }, f.host || '-'), f.name || f.type || '-', copyable(f.url || '-')]), { filter: true })
          : empty('Tidak ada temuan di subdomain', null, true)),
      ];
    },

    'Port Scanner'(d) {
      const ports = (d.open_ports || []).map((s) => { const m = /^(\d+)\/(.*?) \(([\s\S]*)\)$/.exec(s); return m ? [Number(m[1]), m[2], m[3]] : [s, '', '']; });
      const risky = ports.filter(([p]) => RISKY_PORTS.has(p));
      return [
        stats([['IP target', d.target_ip, null, true], ['Port terbuka', d.total_open ?? ports.length], ['Layanan sensitif', risky.length, risky.length ? 'bad' : 'good']]),
        risky.length ? notice('warn', `Layanan sensitif terekspos ke internet: ${risky.map(([p, s]) => `${p}/${s}`).join(', ')}. Pastikan memang harus publik.`) : null,
        section('Port terbuka', ports.length, ports.length
          ? dataTable(['Port', 'Layanan', 'Banner / Info'], ports.map(([p, s, b]) => [el('strong', { class: 'mono' }, p), RISKY_PORTS.has(p) ? el('span', { class: 'chip bad' }, s) : s, b ? mono(b) : '-']))
          : empty('Tidak ada port terbuka terdeteksi')),
      ];
    },

    'Security Headers & Tech'(d) {
      const audit = Object.entries(d.headers_audit || {});
      const missing = audit.filter(([, v]) => v === 'MISSING').length;
      const warnings = d.header_warnings || [];
      const pkgs = Object.entries(d.detected_packages || {});
      const banners = Object.entries(d.banner_versions || {});
      const cookies = d.cookie_issues || [];
      return [
        stats([
          ['Server', d.server, null, true], ['X-Powered-By', d.x_powered_by, null, true],
          ['Header hilang', d.missing_headers_count ?? missing, (d.missing_headers_count ?? missing) ? 'bad' : 'good'],
          ['Header lemah', warnings.length, warnings.length ? 'warn' : 'good'],
          ['WAF', (d.waf_detected || []).join(', ') || 'Tidak terdeteksi', null, true],
        ]),
        d.final_url ? el('div', { class: 'muted small' }, 'URL akhir: ', extLink(d.final_url)) : null,
        section('Security headers', audit.length, audit.length
          ? dataTable(['Header', 'Status', 'Rekomendasi / Catatan'], audit.map(([h, v]) => {
            const w = warnings.find((x) => x.header === h);
            const badge = v === 'PASS' ? el('span', { class: 'badge sev-SECURE' }, 'PASS')
              : v === 'WEAK' ? el('span', { class: 'badge sev-WEAK' }, 'WEAK')
              : el('span', { class: 'badge sev-MEDIUM' }, 'MISSING');
            return [el('strong', { class: 'mono' }, h), badge, w ? w.issue : (v === 'PASS' ? el('span', { class: 'muted' }, '—') : (HEADER_TIPS[h] || '-'))];
          }))
          : empty('Tidak ada data header')),
        section('Teknologi terdeteksi', (d.detected_technologies || []).length, chips(d.detected_technologies, 'good')),
        (d.waf_detected || []).length ? section('WAF', d.waf_detected.length, chips(d.waf_detected, 'warn')) : null,
        banners.length ? section('Versi dari banner server', banners.length, dataTable(['Software', 'Versi'], banners.map(([n, v]) => [n, mono(v)]))) : null,
        section('Library JavaScript', pkgs.length, pkgs.length
          ? dataTable(['Paket', 'Versi', 'Cek advisory'], pkgs.map(([n, v]) => [el('strong', {}, n), mono(v), extLink(`https://osv.dev/list?q=${encodeURIComponent(n)}&ecosystem=npm`, 'OSV.dev ↗')]))
          : el('span', { class: 'muted small' }, 'Tidak ada versi library terdeteksi')),
        section('Cookie tanpa flag keamanan', cookies.length, cookies.length
          ? dataTable(['Cookie', 'Flag yang hilang'], cookies.map((c) => [mono(c.cookie), chips(c.missing_flags || [], 'bad')]))
          : el('span', { class: 'muted small' }, 'Semua cookie memiliki flag yang direkomendasikan (atau tidak ada cookie).')),
      ];
    },

    'Web Crawler'(d) {
      const forms = d.forms || [];
      const maps = d.exposed_sourcemaps || [];
      const secrets = d.exposed_secrets || [];
      const mined = d.mined_parameters || [];
      const csrfs = d.csrf_issues || [];
      const wsEps = d.websocket_endpoints || [];
      const grpcEps = d.grpc_endpoints || [];
      return [
        stats([
          ['Halaman', d.pages_visited], ['Endpoint', d.total_endpoints ?? (d.endpoints || []).length],
          ['Form', forms.length], ['Parameter', (d.parameters || []).length],
          ['SPA Lazy Chunks', d.lazy_chunks_discovered ?? 0],
          ['Secret ditemukan', secrets.length, secrets.length ? 'bad' : 'good'],
          ['Hidden param', mined.length, mined.length ? 'warn' : null],
          ['SourceMap', maps.length, maps.length ? 'bad' : 'good'],
          ['WebSocket / gRPC', wsEps.length + grpcEps.length, (wsEps.length + grpcEps.length) ? 'warn' : null],
        ]),
        wsEps.length ? section('WebSocket Endpoints', wsEps.length, listBox(wsEps)) : null,
        grpcEps.length ? section('gRPC-Web Services', grpcEps.length, listBox(grpcEps)) : null,
        secrets.length ? section('Hardcoded Secrets ditemukan', secrets.length,
          dataTable(['Severity', 'Tipe', 'Confidence', 'Sumber', 'Bukti (masked)'], secrets.map((s) => [
            sevBadge(s.severity), el('strong', {}, s.type), `${s.confidence || '-'}${s.entropy ? ` (${s.entropy}b)` : ''}`,
            copyable(s.source || '-'), mono(s.evidence || '-'),
          ]))) : null,
        csrfs.length ? section('Form POST tanpa token Anti-CSRF', csrfs.length,
          dataTable(['Severity', 'Action', 'Detail'], csrfs.map((c) => [sevBadge(c.severity || 'LOW'), copyable(c.action), c.detail]))) : null,
        mined.length ? section('Parameter tersembunyi (Param Miner)', mined.length,
          dataTable(['Parameter', 'Sinyal', 'URL'], mined.map((m) => [mono(m.param), el('span', { class: 'chip warn' }, m.signal), copyable(m.url || '-')]))) : null,
        maps.length ? section('SourceMap terekspos', maps.length, dataTable(['URL', 'Jumlah source', 'Contoh path'], maps.map((m) => [extLink(m.url), m.sources_count, (m.sample_sources || []).slice(0, 5).join(', ')]))) : null,
        section('Parameter', (d.parameters || []).length, chips(d.parameters)),
        section('Form HTML', forms.length, forms.length
          ? dataTable(['Method', 'Action', 'Input'], forms.map((f) => [el('span', { class: 'badge sev-INFO' }, f.method || 'GET'), copyable(f.action), chips((f.inputs || []).map((i) => `${i.name}${i.type ? ':' + i.type : ''}`))]), { filter: true })
          : el('span', { class: 'muted small' }, 'Tidak ada form ditemukan')),
        section('Endpoint berparameter', (d.parameterized_endpoints || []).length, listBox(d.parameterized_endpoints)),
        section('Semua endpoint', (d.endpoints || []).length, listBox(d.endpoints, { placeholder: 'Filter endpoint…' })),
        section('Script eksternal', (d.scripts || []).length, listBox(d.scripts)),
      ];
    },

    'Directory Fuzzer'(d) {
      let entries = d.entries;
      if (!entries) entries = (d.findings || []).map((s) => { const m = /^\[(\d+)\] (\S+) \((.*)\)$/.exec(s); return m ? { status: Number(m[1]), path: m[2], url: m[3], size: '' } : { path: s }; });
      const cls = (c) => (c >= 500 ? 'bad' : c === 401 || c === 403 ? 'warn' : c >= 200 && c < 300 ? 'good' : '');
      return [
        stats([['Path diuji', d.scanned_paths], ['Ditemukan', d.found_count ?? entries.length, (d.found_count ?? entries.length) ? 'warn' : 'good']]),
        section('Path ditemukan', entries.length, entries.length
          ? dataTable(['Status', 'Path', 'Ukuran', 'URL'], entries.map((e) => [el('span', { class: `chip ${cls(Number(e.status))}` }, e.status ?? '-'), el('strong', { class: 'mono' }, e.path), fmtBytes(e.size), extLink(e.url)]), { filter: true })
          : empty('Tidak ada file/direktori sensitif ditemukan', null, true)),
      ];
    },

    'Misconfiguration Audit'(d) {
      const labels = {
        cors: 'CORS',
        clickjacking: 'Clickjacking',
        http_methods: 'HTTP Methods',
        host_header: 'Host Header',
        cache_control: 'Cache-Control',
      };
      const items = Object.entries(d).filter(([, v]) => v && typeof v === 'object');
      const vuln = items.filter(([, v]) => v.vulnerable).length;
      return [
        stats([['Pemeriksaan', items.length], ['Rentan', vuln, vuln ? 'bad' : 'good']]),
        el('div', { class: 'check-cards' }, items.map(([k, v]) => {
          const sev = v.vulnerable ? String(v.severity || 'MEDIUM').toUpperCase() : String(v.severity || 'SECURE').toUpperCase();
          return el('div', { class: `check-card ${v.vulnerable ? 'vuln' : ''}` },
            el('div', { class: 'head' }, el('strong', {}, labels[k] || k.replace(/_/g, ' ')),
              v.vulnerable ? sevBadge(sev) : el('span', { class: `badge sev-${sev === 'ERROR' ? 'ERROR' : 'SECURE'}` }, sev === 'ERROR' ? 'ERROR' : sev === 'INFO' ? 'INFO' : 'AMAN')),
            el('p', {}, v.detail || '-'));
        })),
      ];
    },

    'Template Vulnerability Audit'(d) {
      const fs = d.findings || [];
      return [
        stats([['Template diuji', d.templates_tested], ['Kerentanan', d.vulnerabilities_found ?? fs.length, fs.length ? 'bad' : 'good']]),
        section('Template yang cocok', fs.length, fs.length
          ? dataTable(['Severity', 'Kerentanan', 'Kategori', 'Path', 'HTTP', 'Diekstrak'], fs.map((f) => [sevBadge(f.severity),
            el('div', {}, el('strong', {}, f.name || f.id), f.description ? el('div', { class: 'muted small' }, f.description) : null),
            f.category || '-', extLink(f.url, f.path), mono(f.status),
            (f.extracted && f.extracted.length) ? chips(f.extracted, 'warn') : el('span', { class: 'muted' }, '—')]))
          : empty('Tidak ada template yang cocok', 'Tidak ditemukan eksposur critical/high dari rule yang dimuat.', true)),
      ];
    },

    'Threat Intelligence & CVE Hunter'(d) {
      const cves = (d.cve_list || []).map((s) => { const m = /^(.*?): (\S+) - ([\s\S]*)$/.exec(s); return m ? [m[1], m[2], m[3]] : ['-', s, '']; });
      const advisoryLink = (idv) => (/^CVE-\d{4}-\d+$/i.test(idv) ? extLink(`https://nvd.nist.gov/vuln/detail/${idv}`, idv) : extLink(`https://osv.dev/vulnerability/${encodeURIComponent(idv)}`, idv));
      return [
        stats([['IP', d.ip, null, true], ['Port (Shodan)', (d.shodan_ports || []).length], ['CPE', (d.cpes || []).length], ['CVE / advisory', d.cve_count ?? cves.length, cves.length ? 'bad' : 'good']]),
        section('Port menurut Shodan InternetDB', (d.shodan_ports || []).length, chips((d.shodan_ports || []).map(String))),
        section('Software (CPE)', (d.cpes || []).length, chips(d.cpes)),
        section('CVE & advisory', cves.length, cves.length
          ? dataTable(['Sumber', 'ID', 'Ringkasan'], cves.map(([src, idv, det]) => [src, advisoryLink(idv), det]), { filter: true })
          : empty('Tidak ada CVE tercatat', null, true)),
      ];
    },

    'DAST Injection Audit'(d) {
      const fs = d.findings || [];
      return [
        stats([['Vektor diuji', d.vectors_tested], ['Vektor blind', d.blind_tested ?? '-'], ['Parameter', (d.parameters_tested || []).length], ['Kerentanan', d.total_vulnerabilities ?? fs.length, fs.length ? 'bad' : 'good']]),
        section('Parameter yang diuji', (d.parameters_tested || []).length, chips(d.parameters_tested)),
        section('Temuan injeksi', fs.length, fs.length
          ? dataTable(['Severity', 'Tipe', 'Keyakinan', 'Method · Param', 'URL', 'Bukti'], fs.map((f) => [sevBadge(f.severity), el('strong', {}, f.type),
            el('span', { class: `chip ${f.confidence === 'confirmed' ? 'good' : ''}` }, f.confidence || 'likely'),
            el('span', { class: 'mono' }, `${f.method || '-'} · ${f.param || '-'}`), copyable(f.url), f.evidence || '-']), { filter: true })
          : empty('Tidak ada injeksi terdeteksi', 'Tidak ada anomali SQLi, XSS, LFI, SSTI, command injection, maupun open redirect.', true)),
      ];
    },

    'TLS/SSL Audit'(d) {
      const fs = d.findings || [];
      if (d.tls_enabled === false) {
        return [
          notice('warn', d.note || d.error || 'TLS tidak aktif pada target ini.'),
          fs.length ? section('Temuan TLS', fs.length, dataTable(['Severity', 'Temuan', 'Detail'], fs.map((f) => [sevBadge(f.severity), el('strong', {}, f.name), f.evidence || '-']))) : null,
        ];
      }
      return [
        stats([
          ['Protokol', d.protocol, null, true],
          ['Cipher', d.cipher, null, true],
          ['Sisa hari', d.days_remaining ?? '-', d.days_remaining != null && d.days_remaining <= 30 ? 'bad' : 'good'],
          ['Chain valid', d.verified ? 'Ya' : 'Tidak', d.verified ? 'good' : 'bad', true],
          ['SAN', d.san_count ?? (d.sans || []).length],
        ]),
        section('Detail Sertifikat', null, dataTable(['Properti', 'Nilai'], [
          ['Subject CN', mono(d.subject_cn || '-')],
          ['Issuer', mono(d.issuer_cn || '-')],
          ['Berlaku mulai', d.not_before || '-'],
          ['Kedaluwarsa', d.not_after || '-'],
        ])),
        (d.sans || []).length ? section('Subject Alternative Names (SAN)', d.sans.length, chips(d.sans)) : null,
        section('Temuan TLS/SSL', fs.length, fs.length
          ? dataTable(['Severity', 'Temuan', 'Detail'], fs.map((f) => [sevBadge(f.severity), el('strong', {}, f.name), f.evidence || '-']))
          : empty('Konfigurasi TLS & sertifikat sehat', null, true)),
      ];
    },

    'DNS & Email Security'(d) {
      if (d.skipped) return [notice('info', `Audit DNS dilewati (${d.note || 'target lokal/IP'}).`)];
      const fs = d.findings || [];
      const dang = d.dangling_cnames || [];
      return [
        stats([
          ['SPF', d.spf?.status || '-', d.spf?.status === 'CONFIGURED' ? 'good' : 'warn', true],
          ['DMARC', d.dmarc?.status || '-', String(d.dmarc?.status || '').includes('STRICT') || String(d.dmarc?.status || '').includes('ENFORCED') ? 'good' : 'warn', true],
          ['CAA', d.caa?.status || '-', d.caa?.status === 'CONFIGURED' ? 'good' : null, true],
          ['Dangling CNAME', dang.length, dang.length ? 'bad' : 'good'],
        ]),
        (d.spf?.records || []).length ? section('Record SPF', d.spf.records.length, chips(d.spf.records)) : null,
        (d.dmarc?.records || []).length ? section('Record DMARC', d.dmarc.records.length, chips(d.dmarc.records)) : null,
        (d.mx || []).length ? section('MX Records', d.mx.length, chips(d.mx)) : null,
        (d.ns || []).length ? section('NS Records', d.ns.length, chips(d.ns)) : null,
        section('Temuan DNS & Email', fs.length, fs.length
          ? dataTable(['Severity', 'Temuan', 'Lokasi', 'Detail'], fs.map((f) => [sevBadge(f.severity), el('strong', {}, f.name), mono(f.location || d.domain), f.evidence || '-']))
          : empty('Konfigurasi DNS & email aman', null, true)),
      ];
    },

    'API Security Audit'(d) {
      const specs = d.specs_found || [];
      const gqls = d.graphql_endpoints || [];
      const eps = d.endpoints || [];
      const whs = d.webhooks || [];
      const wsAud = d.websocket_endpoints_audited || [];
      const fs = d.findings || [];
      return [
        stats([
          ['OpenAPI Specs', specs.length, specs.length ? 'warn' : 'good'],
          ['GraphQL Endpoints', gqls.length, gqls.length ? 'warn' : 'good'],
          ['WebSockets Audited', d.websockets_audited ?? wsAud.length],
          ['Operasi API', eps.length],
          ['Vektor DAST JSON', (d.api_vectors || []).length],
          ['Webhooks (3.1)', whs.length, whs.length ? 'warn' : null],
          ['Temuan API / WS', fs.length, fs.length ? 'bad' : 'good'],
        ]),
        fs.length ? section('Temuan API, GraphQL & WebSocket', fs.length, dataTable(['Severity', 'Temuan', 'Lokasi', 'Bukti'],
          fs.map((f) => [sevBadge(f.severity), el('strong', {}, f.name), copyable(f.url || '-'), f.evidence || '-']))) : null,
        specs.length ? section('OpenAPI / Swagger Specs', specs.length, dataTable(['Judul', 'Versi', 'Endpoint', 'Vektor', 'Tanpa Auth', 'URL'],
          specs.map((s) => [el('strong', {}, s.title), mono(s.version), s.endpoints_count, s.vectors_count, s.unauthenticated_ops_count ?? 0, extLink(s.url)]))) : null,
        whs.length ? section('OpenAPI 3.1 Webhooks', whs.length, dataTable(['Webhook', 'Method', 'Security'],
          whs.map((w) => [mono(w.name), mono(w.method), w.has_security ? el('span', { class: 'badge sev-SECURE' }, 'DECLARED') : sevBadge('LOW')]))) : null,
        gqls.length ? section('GraphQL Deep Audit', gqls.length, dataTable(['Endpoint', 'Introspection', 'Suggestions', 'Batching', 'Alias / Depth', 'Types'],
          gqls.map((g) => [extLink(g.url), g.introspection ? sevBadge('MEDIUM') : el('span', { class: 'badge sev-SECURE' }, 'OFF'),
            g.field_suggestions ? sevBadge('LOW') : el('span', { class: 'badge sev-SECURE' }, 'OFF'),
            g.batching ? sevBadge('LOW') : el('span', { class: 'badge sev-SECURE' }, 'OFF'),
            (g.no_depth_limit ? sevBadge('MEDIUM') : g.alias_overloading ? sevBadge('LOW') : el('span', { class: 'badge sev-SECURE' }, 'OK')),
            `${g.types_count || 0}${(g.mutations && g.mutations.length) ? ` (${g.mutations.length} mut)` : ''}`]))) : null,
        wsAud.length ? section('WebSocket Endpoints Diaudit', wsAud.length, listBox(wsAud)) : null,
        eps.length ? section('Operasi API terdeteksi', eps.length, listBox(eps, { placeholder: 'Filter operasi API…' })) : null,
      ];
    },

    'Authentication & Access Control'(d) {
      const fs = d.findings || [];
      const diffs = d.differential_results || [];
      return [
        stats([
          ['JWT diperiksa', d.jwt_tokens_checked ?? 0],
          ['JWT Active Probes', d.jwt_active_tested ?? 0],
          ['OIDC / JWKS', d.oauth_oidc_checked ?? 0],
          ['BOPLA JSON', d.bopla_checked ?? 0],
          ['Endpoint di-replay', d.differential_endpoints_tested ?? diffs.length],
          ['BOLA/IDOR Probes', d.bola_tested ?? 0],
          ['GraphQL AuthZ', d.graphql_authz_tested ?? 0],
          ['CSRF Probes', d.csrf_tested ?? 0],
          ['Session Replay', d.session_replay_tested ?? 0],
          ['Temuan Auth/AuthZ', fs.length, fs.length ? 'bad' : 'good'],
        ]),
        section('Temuan JWT & Access Control', fs.length, fs.length
          ? dataTable(['Severity', 'Temuan', 'Lokasi', 'Bukti'], fs.map((f) => [sevBadge(f.severity), el('strong', {}, f.name), copyable(f.url || f.location || '-'), f.evidence || '-']))
          : empty('Tidak ada masalah JWT atau Broken Access Control terdeteksi', null, true)),
        diffs.length ? section('Hasil Differential Replay', diffs.length,
          dataTable(['Method', 'URL', 'Primary HTTP', 'Secondary HTTP'], diffs.map((r) => [mono(r.method || 'GET'), copyable(r.url), mono(r.primary_status), mono(r.secondary_status)]))) : null,
      ];
    },

    'SPA Crawler'(d) {
      if (d.available === false) return [notice('info', 'Playwright belum terpasang. Pasang dengan: pip install "web-sentinel[browser]" && playwright install chromium')];
      const fs = d.findings || [];
      return [
        stats([['Halaman dirender', d.pages_rendered ?? 0], ['Route & XHR', (d.endpoints || []).length], ['Vektor JSON', (d.api_vectors || []).length], ['DOM Sink', fs.length, fs.length ? 'bad' : 'good']]),
        fs.length ? section('Temuan DOM Sink Hygiene', fs.length, dataTable(['Severity', 'Temuan', 'Sumber', 'Bukti'], fs.map((f) => [sevBadge(f.severity), el('strong', {}, f.name), copyable(f.url), f.evidence]))) : null,
        section('Routes & XHR Intercepts', (d.endpoints || []).length, listBox(d.endpoints)),
      ];
    },
  };

  function renderGeneric(d) {
    if (!d || typeof d !== 'object') return el('pre', { class: 'json' }, JSON.stringify(d, null, 2));
    const scalars = Object.entries(d).filter(([, v]) => v == null || typeof v !== 'object');
    const nested = Object.entries(d).filter(([, v]) => v != null && typeof v === 'object');
    return [
      scalars.length ? stats(scalars.map(([k, v]) => [k.replace(/_/g, ' '), String(v ?? '-'), null, typeof v !== 'number'])) : null,
      ...nested.map(([k, v]) => section(k.replace(/_/g, ' '), Array.isArray(v) ? v.length : null,
        Array.isArray(v) && v.every((x) => typeof x !== 'object') ? listBox(v.map(String)) : el('pre', { class: 'json' }, JSON.stringify(v, null, 2)))),
    ];
  }

  // ================================================================== VIEW: reports
  function viewReports(_m, life) {
    const body = el('div', {}, el('div', { class: 'card' }, el('div', { class: 'skeleton' })));
    const search = el('input', { type: 'search', class: 'grow', placeholder: 'Cari target atau nama file…', 'aria-label': 'Cari laporan', 'data-search': '' });
    const dirLbl = el('span', { class: 'muted small' });
    app.append(el('div', { class: 'page' },
      pageHead({ title: 'Laporan', sub: 'Laporan yang tersimpan di folder output. Buka untuk melihat temuan secara interaktif.', actions: [btn('Muat ulang', { ico: 'refresh', onclick: load })] }),
      el('div', { class: 'toolbar' }, search, dirLbl),
      body));

    let all = [];
    search.addEventListener('input', draw);

    function draw() {
      const q = search.value.trim().toLowerCase();
      const list = all.filter((r) => !q || `${r.target || ''} ${r.base}`.toLowerCase().includes(q));
      if (!all.length) {
        kids(body, el('div', { class: 'empty' }, el('div', { class: 'big' }, '▤'), el('strong', {}, 'Belum ada laporan'),
          el('span', { class: 'small' }, 'Laporan dibuat otomatis setiap scan selesai (kecuali format "Jangan simpan").'), linkBtn('Scan Baru', '#/new', { kind: 'primary', ico: 'plus' })));
        return;
      }
      const rows = list.map((r) => {
        const open = r.files.json ? `#/reports/${encodeURIComponent(r.files.json)}` : null;
        const tr = el('tr', { class: open ? 'clickable' : '', onclick: open ? () => { location.hash = open; } : null },
          el('td', {}, open ? el('a', { href: open, class: 'mono' }, r.target || r.base) : el('span', { class: 'mono' }, r.target || r.base),
            el('div', { class: 'muted small' }, r.base)),
          el('td', { class: 'nowrap' }, r.scan_time || fmtDate(r.mtime)),
          el('td', {}, r.counts ? miniSev(r.counts) : el('span', { class: 'muted small' }, r.broken ? 'JSON rusak' : 'tanpa JSON')),
          el('td', {}, r.modules.length ? el('span', { title: r.modules.join('\n') }, `${r.modules.length} modul`) : '-'),
          el('td', {}, fileLinks(r.files)));
        tr.querySelectorAll('a').forEach((a) => a.addEventListener('click', (e) => e.stopPropagation()));
        return tr;
      });
      kids(body, el('div', { class: 'table-wrap' }, el('table', { class: 'data' },
        el('thead', {}, el('tr', {}, ['Target', 'Waktu scan', 'Temuan (C/H/M/L)', 'Modul', 'File'].map((h) => el('th', {}, h)))),
        el('tbody', {}, rows.length ? rows : el('tr', {}, el('td', { colspan: 5, class: 'muted' }, 'Tidak ada laporan yang cocok.'))))));
    }

    async function load() {
      try {
        const res = await api('/api/reports');
        if (!life.alive) return;
        all = res.reports;
        dirLbl.textContent = `Folder: ${res.dir}`;
        draw();
      } catch (e) {
        kids(body, notice('error', e.message));
      }
    }
    load();
  }

  function viewReport(name, life) {
    const holder = el('div', { class: 'page' }, pageHead({ crumb: [el('a', { href: '#/reports' }, 'Laporan'), '›', el('span', {}, name)], title: 'Memuat…' }), el('div', { class: 'card' }, el('div', { class: 'skeleton' })));
    app.append(holder);
    const diffHost = el('div');
    Promise.all([api(`/api/reports/${encodeURIComponent(name)}`), api('/api/reports').catch(() => ({ reports: [] }))]).then(([r, all]) => {
      if (!life.alive) return;
      const viewer = ResultsViewer({ route: life, topologyLoader: () => api(`/api/reports/${encodeURIComponent(name)}/topology`) });
      state.viewer = viewer;
      viewer.update(r.results);
      const others = (all.reports || []).filter((x) => x.files && x.files.json && x.files.json !== name);
      kids(holder,
        pageHead({
          crumb: [el('a', { href: '#/reports' }, 'Laporan'), '›', el('span', {}, name)],
          title: el('span', { class: 'mono' }, r.target || name),
          sub: `Waktu scan: ${r.scan_time || '-'} · ${Object.keys(r.results.modules).length} modul`,
          actions: [fileLinks(r.files), btn('Scan ulang', { ico: 'refresh', onclick: () => { sessionStorage.setItem('ws.prefill', JSON.stringify({ target: r.target, modules: Object.keys(r.results.modules).map((k) => modByKey(k)?.id).filter(Boolean) })); location.hash = '#/new'; } })],
        }),
        comparePanel(name, r, others, diffHost, life),
        diffHost,
        viewer.node);
    }).catch((e) => {
      if (!life.alive) return;
      kids(holder, pageHead({ crumb: [el('a', { href: '#/reports' }, 'Laporan')], title: 'Laporan tidak bisa dibuka' }), notice('error', e.message));
    });
  }

  function comparePanel(name, current, others, diffHost, life) {
    if (!others.length) return null;
    // Prefer same-target baselines, newest first.
    const sameTarget = others.filter((o) => o.target === current.target);
    const list = (sameTarget.length ? sameTarget : others);
    const sel = el('select', { 'aria-label': 'Pilih laporan pembanding' },
      el('option', { value: '' }, 'Pilih baseline…'),
      ...list.map((o) => el('option', { value: o.files.json }, `${o.target || o.base} · ${o.scan_time || o.base}`)));
    const go = btn('Bandingkan', { kind: 'primary', size: 'sm', onclick: () => runDiff() });
    async function runDiff() {
      if (!sel.value) return;
      kids(diffHost, el('div', { class: 'card' }, el('div', { class: 'skeleton' })));
      try {
        const res = await api(`/api/reports/${encodeURIComponent(name)}/diff?other=${encodeURIComponent(sel.value)}`);
        if (life.alive) kids(diffHost, renderDiff(res, `/api/reports/${encodeURIComponent(name)}/diff/export?other=${encodeURIComponent(sel.value)}`));
      } catch (e) {
        if (life.alive) kids(diffHost, notice('error', e.message));
      }
    }
    return el('div', { class: 'card' }, el('div', { class: 'toolbar' },
      el('span', { class: 'field-label' }, 'Bandingkan dengan scan sebelumnya'), sel, go,
      el('span', { class: 'muted small' }, 'Lihat temuan baru, yang sudah diperbaiki, dan yang memburuk.')));
  }

  function renderDiff(res, exportBase = null) {
    const d = res.diff, s = d.summary, rk = res.risk || null;
    const groups = [
      ['new', 'Baru', 'bad'], ['regressed', 'Memburuk', 'warn'],
      ['fixed', 'Sudah diperbaiki', 'good'], ['unchanged', 'Tidak berubah', ''],
    ];
    const tbl = (items, showPrev) => dataTable(
      ['Severity', 'Temuan', 'Modul', 'Lokasi'].concat(showPrev ? ['Sebelumnya'] : []),
      items.map((f) => [sevBadge(f.severity), el('strong', {}, f.title), f.module, copyable(f.location)]
        .concat(showPrev ? [sevBadge(f.previous_severity)] : [])), { filter: items.length > 6 });
    const exportActs = exportBase ? el('div', { class: 'actions' },
      linkBtn('HTML Diff', withToken(`${exportBase}&format=html`), { size: 'sm', ico: 'download', title: 'Unduh Executive HTML Diff Report' }),
      linkBtn('PR Markdown', withToken(`${exportBase}&format=md`), { size: 'sm', ico: 'download', title: 'Unduh Markdown Diff untuk PR / Retest' }),
      linkBtn('Delta SARIF', withToken(`${exportBase}&format=sarif`), { size: 'sm', ico: 'download', title: 'Unduh Delta SARIF (khusus temuan baru & regresi)' })) : null;
    const riskChip = rk
      ? el('span', { class: `chip ${rk.risk_delta > 0 ? 'bad' : rk.risk_delta < 0 ? 'good' : ''}` },
          `Risk ${rk.previous_risk_score} → ${rk.current_risk_score} (${rk.risk_delta > 0 ? '+' : ''}${rk.risk_delta})`)
      : null;
    return el('div', { class: 'card stack' },
      el('div', { class: 'card-title' },
        el('div', {},
          el('h3', {}, 'Hasil perbandingan'),
          el('span', { class: 'muted small' }, `vs ${res.previous.scan_time || res.previous.name}`)),
        exportActs),
      el('div', { class: 'chips' },
        riskChip,
        el('span', { class: 'chip bad' }, `+${s.new} baru`),
        el('span', { class: 'chip warn' }, `${s.regressed} memburuk`),
        el('span', { class: 'chip good' }, `−${s.fixed} diperbaiki`),
        el('span', { class: 'chip' }, `${s.unchanged} tetap`)),
      ...groups.filter(([k]) => d[k].length).map(([k, label]) =>
        section(label, d[k].length, tbl(d[k], k === 'regressed'))));
  }

  // ================================================================== VIEW: templates
  function viewTemplates(_m, life) {
    const grid = el('div', { class: 'tmpl-grid' }, el('div', { class: 'card' }, el('div', { class: 'skeleton' })));
    const chipsBar = el('div', { class: 'chips' });
    const search = el('input', { type: 'search', class: 'grow', placeholder: 'Cari nama, path, tag, kategori…', 'aria-label': 'Cari template', 'data-search': '' });
    const info = el('span', { class: 'muted small' });

    const sampleTpl = [
      'id: custom_health_matrix_v4',
      'info:',
      '  name: Custom Internal Health / Metrics Exposure',
      '  severity: low',
      '  category: Information Disclosure',
      '  tags: custom,api,dsl',
      '  description: Internal health endpoint exposes diagnostic metadata.',
      'http:',
      '  - method: GET',
      '    attack: batteringram',
      '    payloads:',
      '      ep:',
      '        - /healthz',
      '        - /actuator/health',
      '    path:',
      '      - "{{BaseURL}}{{ep}}"',
      '    matchers-condition: and',
      '    matchers:',
      '      - type: dsl',
      '        dsl:',
      '          - \'status_code == 200 && icontains(header_value("content-type"), "json")\'',
      '          - \'json_field(body, "status") == "ok" || json_field(body, "status") == "UP"\'',
    ].join('\n');
    const tplArea = el('textarea', { value: sampleTpl, spellcheck: 'false' });
    const tplStatus = el('div', {});
    const playground = el('details', { class: 'advanced tpl-editor' },
      el('summary', {}, 'Template Playground — Validasi & Tambah Rule JSON / Nuclei-YAML (Engine v4)'),
      el('div', { class: 'advanced-body' },
        tplArea,
        el('div', { class: 'toolbar' },
          btn('Validasi Skema', { onclick: async () => {
            try {
              const res = await api('/api/templates/validate', { method: 'POST', body: { raw: tplArea.value } });
              kids(tplStatus, res.valid ? notice('ok', 'Template valid (Engine v4 · JSON/YAML/DSL) dan siap dipakai!') : notice('error', res.errors.join(' · ')));
            } catch (err) { kids(tplStatus, notice('error', err.message)); }
          } }),
          btn('Simpan ke Custom Templates', { kind: 'primary', onclick: async () => {
            try {
              const res = await api('/api/templates', { method: 'POST', body: { raw: tplArea.value } });
              kids(tplStatus, notice('ok', `Template disimpan sebagai ${res.saved}`));
              toast('Template kustom tersimpan', 'ok');
              loadTemplatesList();
            } catch (err) { kids(tplStatus, notice('error', err.message)); }
          } })),
        tplStatus));

    const packsBar = el('div', { class: 'chips' });
    app.append(el('div', { class: 'page' },
      pageHead({ title: 'Template Deteksi (Engine v4 · JSON, YAML, Matrix & DSL)', sub: 'Rule modul 7 mendukung JSON native, Nuclei-style YAML, payloads matrix (batteringram/pitchfork/clusterbomb), safe DSL matcher, curated packs, multi-step & OAST.' }),
      playground,
      el('div', { class: 'card stack' }, el('span', { class: 'field-label' }, 'Curated Template Packs'), packsBar),
      el('div', { class: 'toolbar' }, chipsBar, search, info), grid));

    let all = [];
    let packs = [];
    const sel = new Set();
    let selPack = '';
    search.addEventListener('input', draw);

    function draw() {
      const counts = {};
      all.forEach((t) => { const s = String(t.severity || 'INFO').toUpperCase(); counts[s] = (counts[s] || 0) + 1; });
      kids(packsBar,
        el('button', {
          type: 'button', class: `chip-toggle ${!selPack ? 'active' : ''}`,
          onclick: () => { selPack = ''; draw(); },
        }, 'Semua Pack', el('span', { class: 'n' }, all.length)),
        ...packs.map((p) => el('button', {
          type: 'button', class: `chip-toggle ${selPack === p.id ? 'active' : ''}`, title: p.description,
          onclick: () => { selPack = (selPack === p.id ? '' : p.id); draw(); },
        }, p.id, el('span', { class: 'n' }, p.count))));
      kids(chipsBar, ...SEVS.filter((s) => counts[s]).map((s) => el('button', {
        type: 'button', class: `chip-toggle c-${s} ${sel.has(s) ? 'active' : ''}`, 'aria-pressed': String(sel.has(s)),
        onclick: () => { sel.has(s) ? sel.delete(s) : sel.add(s); draw(); },
      }, s, el('span', { class: 'n' }, counts[s]))));
      const q = search.value.trim().toLowerCase();
      const list = all.filter((t) => (!sel.size || sel.has(String(t.severity).toUpperCase())) &&
        (!selPack || (Array.isArray(t.packs) && t.packs.includes(selPack))) &&
        (!q || JSON.stringify([t.name, t.id, t.category, t.tags, t.packs, t.request, t.requests, t.description]).toLowerCase().includes(q)));
      info.textContent = `${list.length} dari ${all.length} template`;
      kids(grid, ...(list.length ? list.map(templateCard) : [empty('Tidak ada template yang cocok')]));
    }

    function loadTemplatesList() {
      Promise.all([api('/api/templates'), api('/api/templates/packs').catch(() => ({ packs: [] }))])
        .then(([tRes, pRes]) => {
          if (life.alive) {
            all = tRes.templates || [];
            packs = pRes.packs || [];
            draw();
          }
        })
        .catch((e) => kids(grid, notice('error', e.message)));
    }
    loadTemplatesList();
  }

  // ================================================================== VIEW: monitoring & trends
  function renderTrendSvg(points) {
    if (!points || points.length < 2) {
      return el('div', { class: 'muted small' }, 'Minimal 2 pemindaian selesai diperlukan untuk menampilkan grafik tren risiko.');
    }
    const NS = 'http://www.w3.org/2000/svg';
    const W = 720, H = 170, padL = 36, padR = 16, padT = 16, padB = 28;
    const svg = document.createElementNS(NS, 'svg');
    svg.setAttribute('viewBox', `0 0 ${W} ${H}`);
    svg.setAttribute('class', 'trend-svg');
    const mk = (tag, attrs) => {
      const n = document.createElementNS(NS, tag);
      for (const [k, v] of Object.entries(attrs || {})) n.setAttribute(k, String(v));
      return n;
    };
    const maxY = Math.max(100, ...points.map((p) => Number(p.risk_score || 0)));
    const xOf = (i) => padL + (i / (points.length - 1)) * (W - padL - padR);
    const yOf = (v) => padT + (1 - v / maxY) * (H - padT - padB);

    for (const gridVal of [0, 50, 100]) {
      const y = yOf(gridVal);
      svg.append(mk('line', { x1: padL, y1: y, x2: W - padR, y2: y, stroke: '#1f2b47', 'stroke-width': 1 }));
      const lbl = mk('text', { x: 4, y: y + 4, fill: '#8193b2', 'font-size': 10 });
      lbl.textContent = String(gridVal);
      svg.append(lbl);
    }

    const coords = points.map((p, i) => [xOf(i), yOf(Number(p.risk_score || 0))]);
    const areaD = `M ${coords[0][0]} ${yOf(0)} ` + coords.map(([x, y]) => `L ${x} ${y}`).join(' ') + ` L ${coords[coords.length - 1][0]} ${yOf(0)} Z`;
    svg.append(mk('path', { d: areaD, fill: 'rgba(56,189,248,0.12)' }));
    svg.append(mk('polyline', { fill: 'none', stroke: '#38bdf8', 'stroke-width': 2.2, points: coords.map(([x, y]) => `${x},${y}`).join(' ') }));

    points.forEach((p, i) => {
      const [cx, cy] = coords[i];
      const dot = mk('circle', { cx, cy, r: 4, fill: p.risk_score >= 60 ? '#f87171' : p.risk_score >= 25 ? '#fbbf24' : '#34d399', stroke: '#0a0f1c', 'stroke-width': 1.5 });
      const title = document.createElementNS(NS, 'title');
      title.textContent = `${p.domain || p.target} · Risk ${p.risk_score} (${p.total} temuan) · ${fmtDate(p.created)}`;
      dot.append(title);
      svg.append(dot);
    });
    return el('div', { class: 'trend-wrap' }, svg);
  }

  function viewMonitor(_m, life) {
    const wsCard = el('div', { class: 'card stack' }, el('h3', {}, 'Workspaces Multi-Target (SQLite)'), el('div', { class: 'skeleton' }));
    const trendBox = el('div', { class: 'card stack' }, el('h3', {}, 'Tren Risk Score (SQLite)'), el('div', { class: 'skeleton' }));
    const schedList = el('div', { class: 'stack' }, el('div', { class: 'skeleton' }));
    const histDiffCard = el('div', { class: 'card stack', hidden: true });
    const histDiffOut = el('div');
    const histBox = el('div', { class: 'card stack' }, el('h3', {}, 'Riwayat Pemindaian Permanen (SQLite)'), el('div', { class: 'skeleton' }));
    let activeWorkspace = '';

    const sTarget = el('input', { type: 'text', placeholder: 'example.com', spellcheck: 'false' });
    const sWorkspace = el('input', { type: 'text', placeholder: 'default', value: 'default', spellcheck: 'false' });
    const sInterval = el('input', { type: 'number', min: 1, max: 43200, value: '60' });
    const sPreset = el('select', {}, ...state.meta.presets.map((p) => el('option', { value: p.id }, `${p.name} (${p.modules.join(',')})`)));
    const sPacks = el('input', { type: 'text', placeholder: 'quick-wins, v4-dsl (opsional)', spellcheck: 'false' });
    const sNotify = el('input', { type: 'text', placeholder: 'telegram, discord, slack, webhook (opsional)' });
    const sAsync = el('input', { type: 'checkbox', id: 'sched-async', checked: true });
    const schedForm = el('form', { class: 'card stack', onsubmit: async (e) => {
      e.preventDefault();
      const target = sTarget.value.trim();
      if (!target) { toast('Target wajib diisi', 'error'); return; }
      const preset = state.meta.presets.find((p) => p.id === sPreset.value) || state.meta.presets[0];
      try {
        await api('/api/schedules', { method: 'POST', body: {
          target, workspace: sWorkspace.value.trim() || 'default',
          modules: preset.modules, profile: preset.profile || 'appsec', interval_minutes: Number(sInterval.value || 60),
          template_packs: sPacks.value.trim(), async_http: sAsync.checked,
          notify_channels: sNotify.value, authorized: true,
        } });
        sTarget.value = '';
        toast('Jadwal monitoring ditambahkan', 'ok');
        loadAll();
      } catch (err) { toast(err.message, 'error'); }
    } },
      el('h3', {}, 'Tambah Jadwal Continuous Monitoring'),
      el('div', { class: 'fields-grid' },
        el('div', { class: 'field' }, el('label', {}, 'Target'), sTarget),
        el('div', { class: 'field' }, el('label', {}, 'Workspace'), sWorkspace),
        el('div', { class: 'field' }, el('label', {}, 'Preset Modul'), sPreset),
        el('div', { class: 'field' }, el('label', {}, 'Interval (menit)'), sInterval),
        el('div', { class: 'field' }, el('label', {}, 'Template Packs'), sPacks),
        el('div', { class: 'field' }, el('label', {}, 'Alert Diff Channel'), sNotify)),
      el('label', { class: 'checkline', for: 'sched-async' }, sAsync,
        el('span', {}, 'Gunakan Async HTTP Worker (stdlib asyncio) untuk scan terjadwal')),
      el('div', { class: 'submit-bar' },
        el('span', { class: 'muted small' }, 'Hanya mengirim notifikasi jika ditemukan temuan baru atau regresi dibanding scan sebelumnya.'),
        btn('Simpan Jadwal', { kind: 'primary', type: 'submit', ico: 'plus' })));

    const wsRemBox = el('div', { class: 'card stack', hidden: true });
    const digestCard = el('div', { class: 'card stack' });

    app.append(el('div', { class: 'page' },
      pageHead({ title: 'Monitoring, Workspaces & Tren Risiko', sub: 'Pengelompokan project multi-target, grafik tren risiko SQLite, delta remediasi, jadwal monitoring & workspace digest.',
        actions: [
          btn('Ekspor .websentinel-ignore.json', { ico: 'download', onclick: exportIgnoreFromUi }),
          btn('Muat ulang', { ico: 'refresh', onclick: loadAll }),
        ] }),
      wsCard,
      wsRemBox,
      trendBox,
      schedForm,
      el('div', { class: 'card stack' }, el('h3', {}, 'Jadwal Aktif'), schedList),
      digestCard,
      histDiffCard,
      histDiffOut,
      histBox));

    async function loadAll() {
      try {
        const wsQ = activeWorkspace ? `&workspace=${encodeURIComponent(activeWorkspace)}` : '';
        const wsOnly = activeWorkspace ? `?workspace=${encodeURIComponent(activeWorkspace)}` : '';
        const reqs = [
          api('/api/workspaces'),
          api(`/api/trends?limit=30${wsQ}`),
          api(`/api/schedules${wsOnly}`),
          api(`/api/history?limit=40${wsQ}`),
          api(`/api/digests${wsOnly}`),
        ];
        if (activeWorkspace) reqs.push(api(`/api/workspaces/${encodeURIComponent(activeWorkspace)}/trends`).catch(() => null));
        const [wsRes, tr, sc, hi, dgRes, wsTrends] = await Promise.all(reqs);
        if (!life.alive) return;

        const wsList = wsRes.workspaces || [];
        const newWsName = el('input', { type: 'text', placeholder: 'workspace baru (mis. acme-bounty)', spellcheck: 'false' });
        const wsChips = el('div', { class: 'chips' },
          el('button', {
            type: 'button', class: `chip-toggle ${!activeWorkspace ? 'active' : ''}`,
            onclick: () => { activeWorkspace = ''; loadAll(); },
          }, 'Semua Workspace', el('span', { class: 'n' }, wsList.length)),
          ...wsList.map((w) => el('button', {
            type: 'button', class: `chip-toggle ${activeWorkspace === w.name ? 'active' : ''}`,
            title: w.description || `${w.target_count} target · Risk ${w.risk_score}`,
            onclick: () => { activeWorkspace = (activeWorkspace === w.name ? '' : w.name); sWorkspace.value = activeWorkspace || 'default'; loadAll(); },
          }, w.name, el('span', { class: 'n' }, `${w.target_count}T · R${w.risk_score}`))));
        const wsExportBar = activeWorkspace ? el('div', { class: 'actions' },
          linkBtn('Workspace HTML', withToken(`/api/workspaces/${encodeURIComponent(activeWorkspace)}/export?format=html`), { size: 'sm', ico: 'download' }),
          linkBtn('Workspace MD', withToken(`/api/workspaces/${encodeURIComponent(activeWorkspace)}/export?format=md`), { size: 'sm', ico: 'download' }),
          linkBtn('Workspace JSON', withToken(`/api/workspaces/${encodeURIComponent(activeWorkspace)}/export?format=json`), { size: 'sm', ico: 'download' }),
          btn('Digest Preview', { size: 'sm', ico: 'bell', onclick: async () => {
            try {
              const dRes = await api(`/api/workspaces/${encodeURIComponent(activeWorkspace)}/digest`, { method: 'POST', body: { dry_run: true } });
              const rem = dRes.remediation_summary || {};
              toast(`Digest ${dRes.workspace}: Risk ${dRes.risk_score}/100 · ${dRes.target_count}T · +${rem.total_new || 0} baru / -${rem.total_fixed || 0} fix`, 'ok');
            } catch (err) { toast(err.message, 'error'); }
          } })) : null;
        kids(wsCard,
          el('div', { class: 'card-title' },
            el('h3', {}, activeWorkspace ? `Workspace Aktif: ${activeWorkspace}` : 'Workspaces Multi-Target (SQLite)'),
            wsExportBar),
          wsChips,
          el('div', { class: 'toolbar' },
            newWsName,
            btn('Buat Workspace', { size: 'sm', ico: 'plus', onclick: async () => {
              const nm = newWsName.value.trim();
              if (!nm) return;
              try {
                const created = await api('/api/workspaces', { method: 'POST', body: { name: nm } });
                activeWorkspace = created.name;
                sWorkspace.value = created.name;
                toast(`Workspace '${created.name}' siap digunakan`, 'ok');
                loadAll();
              } catch (err) { toast(err.message, 'error'); }
            } })));

        kids(trendBox, el('h3', {}, `Tren Risk Score${activeWorkspace ? ` (${activeWorkspace})` : ' (SQLite)'}`), renderTrendSvg(tr.points || []));

        if (activeWorkspace && wsTrends && Array.isArray(wsTrends.targets_delta)) {
          const rem = wsTrends.remediation_summary || {};
          const sign = (rem.net_risk_delta || 0) > 0 ? '+' : '';
          kids(wsRemBox,
            el('div', { class: 'card-title' },
              el('h3', {}, `Delta Remediasi Workspace · ${activeWorkspace}`),
              el('div', { class: 'chips' },
                el('span', { class: 'chip bad' }, `+${rem.total_new || 0} baru`),
                el('span', { class: 'chip good' }, `-${rem.total_fixed || 0} diperbaiki`),
                el('span', { class: 'chip warn' }, `${rem.total_regressed || 0} regresi`),
                el('span', { class: 'chip' }, `Net Risk ${sign}${rem.net_risk_delta || 0}`))),
            wsTrends.targets_delta.length
              ? dataTable(['Domain', 'Prev Risk', 'Curr Risk', 'Delta', 'Baru', 'Fixed', 'Regresi'], wsTrends.targets_delta.map((td) => [
                mono(td.domain), String(td.previous_risk_score), riskBadge(td.current_risk_score),
                el('span', { class: `chip ${td.risk_delta > 0 ? 'bad' : td.risk_delta < 0 ? 'good' : ''}` }, `${td.risk_delta > 0 ? '+' : ''}${td.risk_delta}`),
                `+${td.new}`, `-${td.fixed}`, String(td.regressed),
              ]))
              : el('span', { class: 'muted small' }, 'Belum ada scan selesai pada workspace ini.'));
          wsRemBox.hidden = false;
        } else {
          wsRemBox.hidden = true;
          kids(wsRemBox);
        }

        // Scheduled Workspace Digests card
        const dWsInp = el('input', { type: 'text', value: activeWorkspace || 'default', placeholder: 'workspace', spellcheck: 'false' });
        const dIntInp = el('input', { type: 'number', min: 5, max: 43200, value: '1440' });
        const dChanInp = el('input', { type: 'text', placeholder: 'slack, discord, telegram, webhook', spellcheck: 'false' });
        const digests = (dgRes && dgRes.digests) || [];
        kids(digestCard,
          el('h3', {}, 'Jadwal Workspace Digest Otomatis'),
          el('div', { class: 'fields-grid' },
            el('div', { class: 'field' }, el('label', {}, 'Workspace'), dWsInp),
            el('div', { class: 'field' }, el('label', {}, 'Interval (menit)'), dIntInp),
            el('div', { class: 'field' }, el('label', {}, 'Channel Notifikasi'), dChanInp)),
          el('div', { class: 'submit-bar' },
            el('span', { class: 'muted small' }, 'Kirim ringkasan konsolidasi multi-target secara berkala.'),
            btn('Tambah Digest', { size: 'sm', kind: 'primary', ico: 'bell', onclick: async () => {
              try {
                await api('/api/digests', {
                  method: 'POST',
                  body: { workspace: dWsInp.value.trim() || 'default', interval_minutes: Number(dIntInp.value) || 1440, notify_channels: dChanInp.value },
                });
                toast('Jadwal digest tersimpan', 'ok');
                loadAll();
              } catch (err) { toast(err.message, 'error'); }
            } })),
          digests.length
            ? dataTable(['Workspace', 'Interval', 'Channel', 'Terkirim Terakhir', 'Aksi'], digests.map((dg) => [
              mono(dg.workspace), `${dg.interval_minutes} mnt`, chips(dg.notify_channels),
              dg.last_sent_at ? ago(dg.last_sent_at) : 'Belum pernah',
              btn('Hapus', { size: 'sm', kind: 'danger', onclick: async () => {
                try { await api(`/api/digests/${dg.id}`, { method: 'DELETE' }); toast('Digest dihapus', 'ok'); loadAll(); }
                catch (err) { toast(err.message, 'error'); }
              } }),
            ]))
            : el('span', { class: 'muted small' }, 'Belum ada jadwal digest workspace.'));

        const schedules = sc.schedules || [];
        kids(schedList, schedules.length
          ? dataTable(['Target', 'Modul', 'Interval', 'Run Terakhir', 'Diff Terakhir', 'Aksi'], schedules.map((s) => [
            mono(s.target), chips(s.modules), `${s.interval_minutes} mnt`, s.last_run ? ago(s.last_run) : 'Belum pernah',
            s.last_diff ? `+${s.last_diff.new} baru · ${s.last_diff.regressed} reg · −${s.last_diff.fixed} fix` : '-',
            el('span', { class: 'file-links' },
              btn('Jalankan', { size: 'sm', ico: 'play', onclick: async () => {
                try { const j = await api(`/api/schedules/${s.id}/run`, { method: 'POST', body: {} }); toast('Scan terjadwal dimulai', 'ok'); location.hash = `#/scans/${j.id}`; }
                catch (err) { toast(err.message, 'error'); }
              } }),
              btn('Hapus', { size: 'sm', kind: 'danger', onclick: async () => {
                try { await api(`/api/schedules/${s.id}`, { method: 'DELETE' }); toast('Jadwal dihapus', 'ok'); loadAll(); }
                catch (err) { toast(err.message, 'error'); }
              } })),
          ]))
          : empty('Belum ada jadwal monitoring', 'Tambahkan jadwal di atas untuk memantau target secara berkala.'));

        const scans = hi.scans || [];
        const doneScans = scans.filter((s) => s.status === 'done');
        if (doneScans.length >= 2) {
          const optLabel = (s) => `${s.domain || s.target} · ${fmtDate(s.created)} (Risk ${s.risk_score})`;
          const prevSel = el('select', { 'aria-label': 'Scan baseline SQLite' },
            ...doneScans.map((s, idx) => el('option', { value: s.id, selected: idx === 1 }, optLabel(s))));
          const currSel = el('select', { 'aria-label': 'Scan terbaru SQLite' },
            ...doneScans.map((s, idx) => el('option', { value: s.id, selected: idx === 0 }, optLabel(s))));
          const runHistDiff = async () => {
            if (!currSel.value || !prevSel.value) return;
            kids(histDiffOut, el('div', { class: 'card' }, el('div', { class: 'skeleton' })));
            try {
              const qs = `current=${encodeURIComponent(currSel.value)}&previous=${encodeURIComponent(prevSel.value)}`;
              const res = await api(`/api/history/diff?${qs}`);
              if (life.alive) kids(histDiffOut, renderDiff(res, `/api/history/diff/export?${qs}`));
            } catch (err) {
              if (life.alive) kids(histDiffOut, notice('error', err.message));
            }
          };
          kids(histDiffCard,
            el('h3', {}, 'Bandingkan Riwayat Scan (Langsung dari SQLite)'),
            el('div', { class: 'toolbar' },
              el('span', { class: 'small muted' }, 'Baseline:'), prevSel,
              el('span', { class: 'small muted' }, 'Current:'), currSel,
              btn('Bandingkan', { kind: 'primary', size: 'sm', onclick: runHistDiff })));
          histDiffCard.hidden = false;
        } else {
          histDiffCard.hidden = true;
          kids(histDiffOut);
        }

        kids(histBox, el('h3', {}, 'Riwayat Pemindaian Permanen (SQLite)'), scans.length
          ? dataTable(['Status', 'Target', 'Risk', 'Temuan', 'HTTP Req', 'Waktu'], scans.map((s) => [
            statusBadge(s.status), mono(s.domain || s.target), riskBadge(s.risk_score), miniSev(s.counts),
            s.telemetry?.requests ? `${s.telemetry.requests} (${s.telemetry.avg_latency_ms || 0}ms)` : '-',
            fmtDate(s.created),
          ]), { filter: true, placeholder: 'Filter riwayat target…' })
          : empty('Belum ada riwayat scan tersimpan di SQLite'));
      } catch (err) {
        if (life.alive) kids(trendBox, notice('error', err.message));
      }
    }
    loadAll();
  }

  function templateCard(t) {
    const req = t.request || (Array.isArray(t.requests) && t.requests[0]) || {};
    const stepNote = Array.isArray(t.requests) && t.requests.length > 1 ? ` (${t.requests.length} steps)` : '';
    const matchers = (t.matchers || []).map((m) => {
      const vals = m.dsl || m.values || m.words || m.regex || m.patterns || (m.min != null || m.max != null ? [`${m.min ?? 0}..${m.max ?? '∞'} B`] : m.min_ms != null ? [`>=${m.min_ms}ms`] : (m.name ? [`${m.name}${m.value ? ': ' + m.value : ''}`] : []));
      const list = Array.isArray(vals) ? vals : [vals];
      return el('li', {}, el('b', {}, m.type || 'matcher'), m.condition ? ` (${m.condition})` : '', m.negative ? ' [negatif]' : '', ': ',
        list.slice(0, 4).map((v, i) => [i ? ', ' : '', el('code', {}, typeof v === 'object' ? JSON.stringify(v) : String(v))]), list.length > 4 ? ` +${list.length - 4}` : '');
    });
    const payloadKeys = (t.payloads && typeof t.payloads === 'object') ? Object.keys(t.payloads) : [];
    const matrixChip = payloadKeys.length
      ? el('span', { class: 'chip warn' }, `Matrix: ${t.attack || (payloadKeys.length === 1 ? 'batteringram' : 'pitchfork')} (${payloadKeys.join(', ')})`)
      : null;
    const packChips = (t.packs && t.packs.length)
      ? el('div', { class: 'chips' }, matrixChip, ...t.packs.map((p) => el('span', { class: 'chip good' }, `pack:${p}`)))
      : (matrixChip ? el('div', { class: 'chips' }, matrixChip) : null);
    return el('article', { class: 'card tmpl' },
      el('div', { class: 'top' }, el('div', {}, el('h3', {}, t.name || t.id, t.custom ? [' ', el('span', { class: 'tag tag-passive' }, 'custom')] : null), el('div', { class: 'muted small' }, t.category || '-', ' · ', el('span', { class: 'mono' }, t.file))), sevBadge(t.severity)),
      el('div', { class: 'req' }, el('b', {}, req.method || 'GET'), (req.path || '/') + stepNote),
      packChips,
      (t.tags && t.tags.length) ? chips(t.tags) : null,
      t.description ? el('div', { class: 'small' }, t.description) : null,
      matchers.length ? el('ul', {}, matchers) : null,
      el('details', {}, el('summary', {}, 'Lihat JSON'), el('pre', { class: 'json' }, JSON.stringify(t, null, 2))));
  }

  // ================================================================== SLIDE-OVER FINDING INSPECTOR
  function closeFindingDrawer() {
    const dr = document.getElementById('finding-drawer');
    const sc = document.getElementById('drawer-scrim');
    if (dr) dr.hidden = true;
    if (sc) sc.hidden = true;
    document.body.classList.remove('no-scroll');
  }

  function openFindingDrawer(f, { onUpdate, openModule } = {}) {
    const dr = document.getElementById('finding-drawer');
    const sc = document.getElementById('drawer-scrim');
    const sevEl = document.getElementById('drawer-sev');
    const titleEl = document.getElementById('drawer-title');
    const bodyEl = document.getElementById('drawer-body');
    if (!dr || !bodyEl) return;

    kids(sevEl,
      el('div', { class: 'chips' },
        sevBadge(f.severity),
        f.confidence ? el('span', { class: 'tag' }, f.confidence) : null,
        f.cvss_score ? el('span', { class: 'ref-tag' }, `CVSS ${f.cvss_score}`) : null,
        f.module ? el('button', { type: 'button', class: 'ref-tag', onclick: () => { closeFindingDrawer(); if (openModule) openModule(f.module); } }, f.module) : null));
    titleEl.textContent = f.title || 'Temuan Keamanan';

    const blocks = [];
    blocks.push(el('div', { class: 'drawer-block' }, el('h4', {}, 'Lokasi Target'), copyable(f.location || '-')));

    if (f.owasp || f.owasp_api || f.asvs || f.cwe) {
      blocks.push(el('div', { class: 'drawer-block' }, el('h4', {}, 'Kepatuhan & Klasifikasi'), refCell(f)));
    }
    if (Array.isArray(f.corroborated_by) && f.corroborated_by.length) {
      blocks.push(el('div', { class: 'drawer-block' }, el('h4', {}, 'Koroborasi Lintas-Modul'),
        el('div', { class: 'chips' }, ...f.corroborated_by.map((m) => el('span', { class: 'chip good' }, `✓ +${m}`)))));
    }
    if (Array.isArray(f.affected_locations) && f.affected_locations.length > 1) {
      blocks.push(el('div', { class: 'drawer-block' },
        el('h4', {}, `Lokasi Terdampak (${f.affected_count || f.affected_locations.length})`),
        el('div', { class: 'stack' }, ...f.affected_locations.slice(0, 12).map((u) => copyable(u)))));
    }
    blocks.push(el('div', { class: 'drawer-block' }, el('h4', {}, 'Bukti & Detail'),
      el('div', { class: 'small' }, f.detail || '-')));

    if (f.poc_curl) {
      blocks.push(el('div', { class: 'drawer-block' },
        el('div', { class: 'field-head' }, el('h4', {}, 'Proof-of-Concept (curl)'),
          btn('Salin PoC', { size: 'sm', ico: 'copy', onclick: () => copyText(f.poc_curl) })),
        el('pre', { class: 'poc-pre' }, f.poc_curl)));
    }
    if (f.remediation) {
      blocks.push(el('div', { class: 'drawer-block' }, el('h4', {}, 'Rekomendasi Perbaikan'),
        el('div', { class: 'small' }, f.remediation),
        ...(f.references || []).map((u) => el('div', { class: 'small' }, extLink(u, u)))));
    }

    if (f.fingerprint) {
      const TRIAGE_OPTS = [['open', 'Open'], ['false_positive', 'False Positive'], ['accepted_risk', 'Accepted Risk'], ['fixed', 'Fixed']];
      const stSel = el('select', { 'aria-label': 'Status triage' },
        ...TRIAGE_OPTS.map(([v, lbl]) => el('option', { value: v, selected: (f.triage_status || 'open') === v }, lbl)));
      const noteInp = el('textarea', { rows: 2, placeholder: 'Catatan triage / tiket remediasi…', value: f.triage_note || '' });
      blocks.push(el('div', { class: 'card stack' },
        el('div', { class: 'field-head' }, el('strong', { class: 'small' }, 'Triage & Baseline'), el('code', { class: 'small' }, f.fingerprint.slice(0, 12))),
        el('div', { class: 'field' }, el('label', {}, 'Status'), stSel),
        el('div', { class: 'field' }, el('label', {}, 'Catatan'), noteInp),
        btn('Simpan Triage', { kind: 'primary', size: 'sm', onclick: async () => {
          try {
            await api('/api/triage', { method: 'POST', body: { fingerprint: f.fingerprint, status: stSel.value, note: noteInp.value.trim(), target: f.location || '' } });
            f.triage_status = stSel.value;
            f.triage_note = noteInp.value.trim();
            f.suppressed = stSel.value === 'false_positive' || stSel.value === 'accepted_risk';
            toast(`Triage disimpan: ${stSel.value}`, 'ok');
            if (onUpdate) onUpdate();
          } catch (err) { toast(err.message, 'error'); }
        } })));
    }

    // 1-click Issue Tracker Export right from inspector
    const provSel = el('select', { 'aria-label': 'Issue tracker provider' },
      el('option', { value: 'github' }, 'GitHub Issues'),
      el('option', { value: 'gitlab' }, 'GitLab Issues'),
      el('option', { value: 'jira' }, 'Jira'));
    const issOut = el('div', { class: 'small muted' });
    async function runIssue(dryRun) {
      issOut.textContent = 'Memproses…';
      try {
        const res = await api('/api/issues/export', {
          method: 'POST',
          body: {
            provider: provSel.value,
            target: f.location || 'target',
            findings: [f],
            min_severity: String(f.severity || 'low').toLowerCase(),
            dry_run: dryRun,
          },
        });
        issOut.textContent = dryRun
          ? `Dry-run (${provSel.value}): eligible=${res.eligible}, preview=${(res.preview || []).length} tiket siap dibuat.`
          : `Live (${provSel.value}): dibuat=${res.created_count}, duplikat dilewati=${res.skipped_duplicates}.`;
        toast(dryRun ? 'Pratinjau tiket siap' : 'Ekspor issue selesai', 'ok');
      } catch (err) {
        issOut.textContent = err.message;
        toast(err.message, 'error');
      }
    }
    blocks.push(el('div', { class: 'card stack' },
      el('strong', { class: 'small' }, 'Ekspor ke Issue Tracker (Deduped)'),
      el('div', { class: 'toolbar' }, provSel,
        btn('Dry-Run', { size: 'sm', ico: 'eye', onclick: () => runIssue(true) }),
        btn('Buat Tiket', { size: 'sm', kind: 'primary', ico: 'send', onclick: () => runIssue(false) })),
      issOut));

    kids(bodyEl, ...blocks);
    dr.hidden = false;
    if (sc) sc.hidden = false;
    document.body.classList.add('no-scroll');
  }

  // ================================================================== VIEW: Executive Overview (#/overview)
  function renderRiskGaugeSvg(score) {
    const ns = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(ns, 'svg');
    svg.setAttribute('viewBox', '0 0 180 112');
    svg.setAttribute('class', 'gauge-svg');
    svg.setAttribute('role', 'img');
    svg.setAttribute('aria-label', `Skor Risiko ${score} dari 100`);

    const s = Math.max(0, Math.min(100, Number(score || 0)));
    const r = 68;
    const len = Math.PI * r;
    const dPath = 'M 22 92 A 68 68 0 0 1 158 92';
    const color = s >= 70 ? 'var(--danger)' : s >= 35 ? 'var(--warn)' : 'var(--ok)';
    const tier = s >= 70 ? 'Tinggi' : s >= 35 ? 'Sedang' : 'Rendah';

    const track = document.createElementNS(ns, 'path');
    track.setAttribute('d', dPath);
    track.setAttribute('class', 'gauge-track');
    svg.appendChild(track);

    const fill = document.createElementNS(ns, 'path');
    fill.setAttribute('d', dPath);
    fill.setAttribute('class', 'gauge-fill');
    fill.setAttribute('stroke', color);
    fill.setAttribute('stroke-dasharray', String(len));
    fill.setAttribute('stroke-dashoffset', String(len * (1 - s / 100)));
    svg.appendChild(fill);

    const txt = document.createElementNS(ns, 'text');
    txt.setAttribute('x', '90'); txt.setAttribute('y', '78'); txt.setAttribute('text-anchor', 'middle');
    txt.setAttribute('class', 'gauge-num');
    txt.textContent = String(s);
    svg.appendChild(txt);

    const sub = document.createElementNS(ns, 'text');
    sub.setAttribute('x', '90'); sub.setAttribute('y', '98'); sub.setAttribute('text-anchor', 'middle');
    sub.setAttribute('class', 'gauge-sub');
    sub.textContent = `RISK · ${tier}`;
    svg.appendChild(sub);
    return svg;
  }

  function viewOverview(_m, life) {
    const heroBox = el('div', { class: 'overview-hero' }, el('div', { class: 'skeleton' }), el('div', { class: 'skeleton' }));
    const distCard = el('div', { class: 'card stack' });
    const trendCard = el('div', { class: 'card stack' });
    const wsBox = el('div', { class: 'card stack' });
    const recentBox = el('div', { class: 'card list-card' });

    const quickInp = el('input', { type: 'text', placeholder: 'Mulai audit cepat: example.com atau https://api.site.com', spellcheck: 'false' });
    const quickForm = el('form', { class: 'card stack', onsubmit: (e) => {
      e.preventDefault();
      const target = quickInp.value.trim();
      if (!target) { location.hash = '#/new'; return; }
      try { sessionStorage.setItem('ws.prefill', JSON.stringify({ target })); } catch { /* ignore */ }
      location.hash = '#/new';
    } },
      el('div', { class: 'card-title' },
        el('h3', {}, 'Quick Launch Audit'),
        el('span', { class: 'muted small' }, 'Tekan Ctrl+K kapan saja untuk Command Palette')),
      el('div', { class: 'quick-launch' },
        quickInp,
        btn('Konfigurasi Scan', { kind: 'primary', type: 'submit', ico: 'play' }),
        btn('Bug Bounty Preset', { ico: 'search', onclick: () => {
          const target = quickInp.value.trim();
          try { sessionStorage.setItem('ws.prefill', JSON.stringify({ target, profile: 'bugbounty', modules: ['1', '3', '4', '5', '6', '7', '9', '11', '12'] })); } catch { /* ignore */ }
          location.hash = '#/new';
        } })));

    app.append(el('div', { class: 'page' },
      pageHead({
        title: 'Executive Security Overview',
        sub: 'Ringkasan postur keamanan lintas target, distribusi kerentanan, tren risiko, dan ekosistem audit.',
        actions: [
          btn('Scan Baru', { kind: 'primary', ico: 'plus', onclick: () => { location.hash = '#/new'; } }),
          btn('Hub & Plugins', { ico: 'plug', onclick: () => { location.hash = '#/hub'; } }),
        ],
      }),
      heroBox,
      quickForm,
      el('div', { class: 'grid-2' }, distCard, trendCard),
      el('div', { class: 'grid-2' }, wsBox, recentBox)));

    (async () => {
      try {
        const [wsRes, hiRes, trRes, jobsRes, plgRes] = await Promise.all([
          api('/api/workspaces'),
          api('/api/history?limit=25'),
          api('/api/trends?limit=25'),
          api('/api/jobs'),
          api('/api/plugins').catch(() => ({ valid: [], errors: [] })),
        ]);
        if (!life.alive) return;

        const workspaces = wsRes.workspaces || [];
        const scans = hiRes.scans || [];
        const jobs = jobsRes.jobs || [];
        const activeJobs = jobs.filter((j) => j.status === 'running' || j.status === 'queued');

        const agg = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
        let maxRisk = 0;
        if (workspaces.length) {
          workspaces.forEach((w) => {
            maxRisk = Math.max(maxRisk, Number(w.risk_score || 0));
            const c = w.counts || {};
            SEVS.forEach((s) => { agg[s] += Number(c[s] || 0); });
          });
        } else if (scans.length) {
          const last = scans[0];
          maxRisk = Number(last.risk_score || 0);
          const c = last.counts || {};
          SEVS.forEach((s) => { agg[s] += Number(c[s] || 0); });
        }
        const totalFindings = SEVS.reduce((acc, s) => acc + agg[s], 0);
        const critHigh = agg.CRITICAL + agg.HIGH;
        const tplCount = state.meta?.template_count || 63;
        const plugCount = (plgRes.valid || []).length;

        kids(heroBox,
          el('div', { class: 'gauge-box' },
            renderRiskGaugeSvg(maxRisk),
            el('div', { class: 'small muted' }, `${workspaces.length} workspace · ${scans.length} riwayat scan`)),
          el('div', { class: 'kpi-grid' },
            el('div', { class: `kpi ${critHigh ? 'tone-bad' : 'tone-good'}` },
              el('span', { class: 'k' }, 'Critical & High'),
              el('span', { class: 'v' }, String(critHigh)),
              el('span', { class: 'sub' }, `${agg.CRITICAL} CRIT · ${agg.HIGH} HIGH`)),
            el('div', { class: 'kpi tone-accent' },
              el('span', { class: 'k' }, 'Total Temuan Aktif'),
              el('span', { class: 'v' }, String(totalFindings)),
              el('span', { class: 'sub' }, `${agg.MEDIUM} MED · ${agg.LOW} LOW · ${agg.INFO} INFO`)),
            el('div', { class: `kpi ${activeJobs.length ? 'tone-warn' : ''}` },
              el('span', { class: 'k' }, 'Aktivitas Scan'),
              el('span', { class: 'v' }, String(activeJobs.length)),
              el('span', { class: 'sub' }, activeJobs.length ? 'Sedang berjalan / antre' : `${jobs.length} sesi ini · ${scans.length} tersimpan`)),
            el('div', { class: 'kpi tone-good' },
              el('span', { class: 'k' }, 'Engine & Ekosistem'),
              el('span', { class: 'v' }, `${tplCount}+`),
              el('span', { class: 'sub' }, `Template v4 · ${plugCount} plugin aktif`))));

        // Severity distribution bar
        const bar = el('div', { class: 'sev-dist-bar' },
          ...(totalFindings
            ? SEVS.filter((s) => agg[s] > 0).map((s) => {
                const seg = el('div', { class: `sev-dist-seg c-${s}`, title: `${s}: ${agg[s]}` });
                seg.style.width = `${(agg[s] / totalFindings) * 100}%`;
                return seg;
              })
            : []));
        const legend = el('div', { class: 'sev-legend' },
          ...SEVS.map((s) => el('span', { class: 'sev-legend-item' },
            el('span', { class: `sev-legend-dot c-${s}` }),
            el('strong', {}, s),
            el('span', { class: 'muted' }, String(agg[s])))));
        kids(distCard,
          el('div', { class: 'card-title' }, el('h3', {}, 'Distribusi Severity Global'), el('a', { href: '#/reports', class: 'small' }, 'Lihat laporan →')),
          totalFindings ? [bar, legend] : empty('Belum ada temuan terbuka', 'Jalankan scan pertama dari Quick Launch di atas atau halaman Scan Baru.', true));

        kids(trendCard,
          el('div', { class: 'card-title' }, el('h3', {}, 'Tren Risk Score Terbaru'), el('a', { href: '#/monitor', class: 'small' }, 'Detail monitoring →')),
          renderTrendSvg(trRes.points || []));

        kids(wsBox,
          el('div', { class: 'card-title' }, el('h3', {}, 'Postur Workspaces'), el('a', { href: '#/monitor', class: 'small' }, 'Kelola →')),
          workspaces.length
            ? dataTable(['Workspace', 'Target', 'Risk', 'Temuan', 'Ekspor'], workspaces.slice(0, 6).map((w) => [
              mono(w.name), String(w.target_count), riskBadge(w.risk_score), String(w.total_findings),
              linkBtn('HTML', withToken(`/api/workspaces/${encodeURIComponent(w.name)}/export?format=html`), { size: 'sm', ico: 'download' }),
            ]))
            : empty('Belum ada workspace', 'Buat workspace di Monitoring atau saat memulai Scan Baru.'));

        const mergedRecent = [
          ...jobs.slice(0, 5).map((j) => ({ href: `#/scans/${j.id}`, title: j.domain || j.target, sub: `${STATUS_LABEL[j.status] || j.status} · ${ago(j.created)}`, badge: statusBadge(j.status), sev: miniSev(j.counts) })),
          ...scans.filter((s) => !jobs.some((j) => j.id === s.id)).slice(0, 5).map((s) => ({ href: '#/monitor', title: s.domain || s.target, sub: `SQLite · ${s.workspace || 'default'} · ${ago(s.created)}`, badge: riskBadge(s.risk_score), sev: miniSev(s.counts) })),
        ].slice(0, 6);
        kids(recentBox,
          el('div', { class: 'card-title' }, el('h3', {}, 'Aktivitas & Riwayat Terbaru'), el('a', { href: '#/scans', class: 'small' }, 'Semua scan →')),
          ...(mergedRecent.length
            ? mergedRecent.map((item) => el('a', { class: 'row', href: item.href },
              el('div', { class: 'grow' }, el('span', { class: 't' }, item.title), el('span', { class: 's' }, item.sub)),
              item.sev, item.badge))
            : [el('div', { class: 'row' }, el('span', { class: 'muted small' }, 'Belum ada aktivitas scan.'))]));
      } catch (err) {
        if (life.alive) kids(heroBox, notice('error', err.message));
      }
    })();
  }

  // ================================================================== VIEW: Hub & Plugins (#/hub)
  function viewHub(_m, life) {
    const plugCard = el('div', { class: 'card stack' });
    const trafficCard = el('div', { class: 'card stack' });
    const wlCard = el('div', { class: 'card stack' });

    // 1. Traffic Import Workbench (HAR 1.2 & Burp Suite XML)
    const kindSel = el('select', { 'aria-label': 'Format traffic' },
      el('option', { value: 'har' }, 'Browser HAR 1.2 (.har / JSON)'),
      el('option', { value: 'burp' }, 'Burp Suite Save Items (.xml)'));
    const rawTraffic = el('textarea', { rows: 6, placeholder: 'Tempel JSON HAR 1.2 atau Burp Suite XML di sini, atau pilih/tarik file ke kotak di atas…', spellcheck: 'false' });
    const previewOut = el('div', { class: 'stack' });
    let lastPreview = null;

    const dropzone = el('div', { class: 'dropzone' },
      el('div', { class: 'stack' },
        el('strong', {}, 'Tarik & lepas file .har / .xml ke sini'),
        el('div', { class: 'small muted' }, 'Seluruh parsing berjalan lokal — token rahasia tidak pernah dicatat ulang di log.'),
        el('div', {}, fileLoadBtn('Pilih file .har atau .xml dari perangkat', '.har,.json,.xml', (txt, name) => {
          rawTraffic.value = txt;
          if (name.toLowerCase().endsWith('.xml') || txt.trim().startsWith('<')) kindSel.value = 'burp';
          else kindSel.value = 'har';
          toast(`File dimuat: ${name}`, 'ok');
          runPreview();
        }))));
    dropzone.addEventListener('dragover', (e) => { e.preventDefault(); dropzone.classList.add('dragover'); });
    dropzone.addEventListener('dragleave', () => dropzone.classList.remove('dragover'));
    dropzone.addEventListener('drop', (e) => {
      e.preventDefault();
      dropzone.classList.remove('dragover');
      const file = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
      if (!file) return;
      const r = new FileReader();
      r.onload = () => {
        const txt = String(r.result || '');
        rawTraffic.value = txt;
        kindSel.value = file.name.toLowerCase().endsWith('.xml') || txt.trim().startsWith('<') ? 'burp' : 'har';
        toast(`File dimuat: ${file.name}`, 'ok');
        runPreview();
      };
      r.readAsText(file);
    });

    async function runPreview() {
      const content = rawTraffic.value.trim();
      if (!content) { toast('Isi atau pilih file HAR / Burp XML terlebih dahulu.', 'error'); return; }
      try {
        const res = await api('/api/import/preview', { method: 'POST', body: { type: kindSel.value, content } });
        lastPreview = { type: kindSel.value, content, summary: res };
        const firstHost = (res.hosts && res.hosts[0]) || '';
        kids(previewOut,
          stats([
            ['Requests', res.requests_parsed],
            ['URLs', res.urls],
            ['Forms', res.forms],
            ['JSON Vectors', res.api_vectors, res.api_vectors ? 'good' : ''],
            ['Params', res.params],
            ['JWT Terdeteksi', res.tokens_detected, res.tokens_detected ? 'warn' : ''],
          ]),
          res.hosts && res.hosts.length ? el('div', { class: 'field' }, el('span', { class: 'field-label' }, 'Host Terdeteksi'), chips(res.hosts)) : null,
          el('div', { class: 'actions' },
            btn('Gunakan di Scan Baru (DAST + AuthZ)', { kind: 'primary', ico: 'play', onclick: () => {
              const pre = {
                target: firstHost,
                modules: ['3', '4', '7', '9', '12'],
                import_har: lastPreview.type === 'har' ? lastPreview.content : '',
                import_burp: lastPreview.type === 'burp' ? lastPreview.content : '',
              };
              try { sessionStorage.setItem('ws.prefill', JSON.stringify(pre)); } catch { /* ignore */ }
              location.hash = '#/new';
            } })));
        toast('Pratinjau traffic berhasil dianalisis', 'ok');
      } catch (err) {
        kids(previewOut, notice('error', err.message));
      }
    }

    kids(trafficCard,
      el('div', { class: 'card-title' }, el('h3', {}, 'HAR 1.2 & Burp Suite XML Traffic Workbench')),
      dropzone,
      el('div', { class: 'toolbar' }, kindSel, btn('Analisis & Pratinjau', { kind: 'primary', size: 'sm', ico: 'eye', onclick: runPreview })),
      rawTraffic,
      previewOut);

    async function loadHub() {
      try {
        const [plgRes, wlRes] = await Promise.all([
          api('/api/plugins'),
          api('/api/wordlists/profiles'),
        ]);
        if (!life.alive) return;

        // Plugins card + scaffold form
        const pIdInp = el('input', { type: 'text', placeholder: 'custom_header_check', spellcheck: 'false' });
        const pNameInp = el('input', { type: 'text', placeholder: 'Custom Header Audit (opsional)', spellcheck: 'false' });
        const pKindSel = el('select', { 'aria-label': 'Jenis plugin' },
          el('option', { value: 'passive' }, 'passive'),
          el('option', { value: 'active' }, 'active'),
          el('option', { value: 'intrusive' }, 'intrusive'));
        const validPlugs = plgRes.valid || [];
        const errPlugs = plgRes.errors || [];
        const plugRows = [
          ...validPlugs.map((p) => [mono(p.id), p.name, el('span', { class: `tag tag-${p.kind}` }, p.kind), sevBadge('SECURE'), el('code', {}, p.source || '-')]),
          ...errPlugs.map((e) => [mono(e.id || '-'), '-', '-', sevBadge('ERROR'), `${e.source}: ${(e.errors || []).join('; ')}`]),
        ];
        kids(plugCard,
          el('div', { class: 'card-title' },
            el('h3', {}, `AuditPlugin Manager (${validPlugs.length} aktif${errPlugs.length ? `, ${errPlugs.length} error` : ''})`),
            btn('Muat ulang', { size: 'sm', ico: 'refresh', onclick: loadHub })),
          plugRows.length
            ? dataTable(['Plugin ID', 'Nama', 'Tipe', 'Status', 'Sumber / Error'], plugRows)
            : empty('Belum ada AuditPlugin terdaftar', 'Buat skeleton plugin baru di bawah atau jalankan server dengan --plugins-dir <folder>.'),
          el('div', { class: 'fields-grid' },
            el('div', { class: 'field' }, el('label', {}, 'ID Plugin Baru'), pIdInp),
            el('div', { class: 'field' }, el('label', {}, 'Nama Tampilan'), pNameInp),
            el('div', { class: 'field' }, el('label', {}, 'Tipe'), pKindSel)),
          el('div', { class: 'submit-bar' },
            el('span', { class: 'muted small' }, 'Generate starter class AuditPlugin (.py) siap pakai.'),
            btn('Scaffold Plugin (.py)', { kind: 'primary', size: 'sm', ico: 'plus', onclick: async () => {
              if (!pIdInp.value.trim()) { toast('Masukkan ID plugin terlebih dahulu.', 'error'); return; }
              try {
                const created = await api('/api/plugins/scaffold', {
                  method: 'POST',
                  body: { id: pIdInp.value.trim(), name: pNameInp.value.trim(), kind: pKindSel.value },
                });
                toast(`Plugin dibuat: ${created.path}`, 'ok');
                pIdInp.value = ''; pNameInp.value = '';
                loadHub();
              } catch (err) { toast(err.message, 'error'); }
            } })));

        // Wordlist profiles explorer
        const wprofs = wlRes.profiles || [];
        kids(wlCard,
          el('div', { class: 'card-title' }, el('h3', {}, `Curated Wordlist Profiles (${wprofs.length})`)),
          dataTable(['Profile', 'Paths', 'Nama', 'Deskripsi', 'Aksi'], wprofs.map((w) => [
            mono(w.id), String(w.count), w.name, w.description,
            btn('Pakai di Scan', { size: 'sm', ico: 'play', onclick: () => {
              try { sessionStorage.setItem('ws.prefill', JSON.stringify({ wordlist_profile: w.id, modules: ['3', '5', '7'] })); } catch { /* ignore */ }
              location.hash = '#/new';
            } }),
          ])));
      } catch (err) {
        if (life.alive) kids(plugCard, notice('error', err.message));
      }
    }

    app.append(el('div', { class: 'page' },
      pageHead({
        title: 'Hub · Plugins, Traffic Import & Wordlists',
        sub: 'Kelola AuditPlugin kustom, pratinjau rekaman HAR/Burp sebelum audit, dan jelajahi profil wordlist kurasi.',
      }),
      trafficCard,
      plugCard,
      wlCard));
    loadHub();
  }

  // ================================================================== GLOBAL COMMAND PALETTE (Ctrl+K)
  const cmdState = { items: [], filtered: [], idx: 0 };
  async function openCommandPalette() {
    const dlg = document.getElementById('cmd-palette');
    const inp = document.getElementById('cmd-input');
    if (!dlg || !inp) return;
    inp.value = '';
    cmdState.idx = 0;

    const baseItems = [
      { group: 'Navigasi', label: 'Executive Overview', sub: '#/overview', run: () => { location.hash = '#/overview'; } },
      { group: 'Navigasi', label: 'Scan Baru', sub: '#/new', run: () => { location.hash = '#/new'; } },
      { group: 'Navigasi', label: 'Daftar Pemindaian', sub: '#/scans', run: () => { location.hash = '#/scans'; } },
      { group: 'Navigasi', label: 'Laporan Tersimpan', sub: '#/reports', run: () => { location.hash = '#/reports'; } },
      { group: 'Navigasi', label: 'Monitoring & Workspaces', sub: '#/monitor', run: () => { location.hash = '#/monitor'; } },
      { group: 'Navigasi', label: 'Katalog Template & Playground', sub: '#/templates', run: () => { location.hash = '#/templates'; } },
      { group: 'Navigasi', label: 'Hub · Plugins, HAR/Burp & Wordlists', sub: '#/hub', run: () => { location.hash = '#/hub'; } },
      { group: 'Navigasi', label: 'Attack Surface Topology', sub: '#/topology', run: () => { location.hash = '#/topology'; } },
      { group: 'Aksi Cepat', label: 'Ganti Tema Gelap / Terang', sub: 'Toggle dark/light theme', run: () => toggleTheme() },
      { group: 'Aksi Cepat', label: 'Ekspor .websentinel-ignore.json', sub: 'Unduh baseline suppression dari Triage', run: () => exportIgnoreFromUi() },
      { group: 'Aksi Cepat', label: 'Pintasan Keyboard', sub: 'Tampilkan daftar shortcut', run: () => openModal(document.getElementById('shortcuts')) },
    ];
    cmdState.items = baseItems;
    drawCommandPalette();
    openModal(dlg);
    setTimeout(() => inp.focus(), 20);

    try {
      const [jobsRes, wsRes, repRes] = await Promise.all([
        api('/api/jobs').catch(() => ({ jobs: [] })),
        api('/api/workspaces').catch(() => ({ workspaces: [] })),
        api('/api/reports').catch(() => ({ reports: [] })),
      ]);
      const dynamic = [];
      (jobsRes.jobs || []).slice(0, 6).forEach((j) => dynamic.push({
        group: 'Scan Terbaru', label: j.domain || j.target, sub: `${STATUS_LABEL[j.status] || j.status} · ${j.id}`,
        run: () => { location.hash = `#/scans/${j.id}`; },
      }));
      (wsRes.workspaces || []).slice(0, 6).forEach((w) => dynamic.push({
        group: 'Workspaces', label: w.name, sub: `${w.target_count} target · Risk ${w.risk_score}/100`,
        run: () => { location.hash = '#/monitor'; },
      }));
      (repRes.reports || []).slice(0, 6).forEach((r) => {
        if (r.files && r.files.json) {
          dynamic.push({
            group: 'Laporan', label: r.target || r.base, sub: r.files.json,
            run: () => { location.hash = `#/reports/${encodeURIComponent(r.files.json)}`; },
          });
        }
      });
      cmdState.items = [...baseItems, ...dynamic];
      if (isModalOpen(dlg)) drawCommandPalette();
    } catch { /* keep base items */ }
  }

  function drawCommandPalette() {
    const inp = document.getElementById('cmd-input');
    const list = document.getElementById('cmd-list');
    if (!inp || !list) return;
    const q = inp.value.trim().toLowerCase();
    cmdState.filtered = q
      ? cmdState.items.filter((it) => `${it.group} ${it.label} ${it.sub}`.toLowerCase().includes(q))
      : cmdState.items;
    if (cmdState.idx >= cmdState.filtered.length) cmdState.idx = 0;

    if (!cmdState.filtered.length) {
      kids(list, el('div', { class: 'cmd-empty muted small' }, 'Tidak ada perintah yang cocok.'));
      return;
    }
    const nodes = [];
    let lastGroup = '';
    cmdState.filtered.forEach((it, idx) => {
      if (it.group !== lastGroup) {
        lastGroup = it.group;
        nodes.push(el('div', { class: 'cmd-group' }, it.group));
      }
      nodes.push(el('button', {
        type: 'button', role: 'option',
        class: `cmd-item ${idx === cmdState.idx ? 'selected' : ''}`,
        onclick: () => { closeModal(document.getElementById('cmd-palette')); it.run(); },
      }, el('span', {}, it.label), el('span', { class: 'cmd-sub' }, it.sub || '')));
    });
    kids(list, ...nodes);
  }

  // ================================================================== global status, controls & keys
  async function refreshStatus() {
    try {
      const s = await api('/api/status');
      state.lastStatus = s;
      const runningN = s.running_count ?? (s.running ? 1 : 0);
      const n = runningN + s.queued;
      for (const id of ['nav-running', 'bnav-running']) {
        const badge = document.getElementById(id);
        if (!badge) continue;
        badge.hidden = !n;
        badge.textContent = n;
        badge.title = runningN ? `Berjalan: ${runningN} scan${s.queued ? ` · ${s.queued} antre` : ''}` : '';
      }
    } catch { /* indicator already updated */ }
  }

  function isTyping(t) {
    return t && (t.isContentEditable || ['INPUT', 'TEXTAREA', 'SELECT'].includes(t.tagName));
  }

  document.addEventListener('keydown', (e) => {
    const cmdDlg = document.getElementById('cmd-palette');
    const scDlg = document.getElementById('shortcuts');

    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
      e.preventDefault();
      if (isModalOpen(cmdDlg)) closeModal(cmdDlg);
      else openCommandPalette();
      return;
    }
    if (e.key === 'Escape') {
      if (isModalOpen(cmdDlg)) { closeModal(cmdDlg); return; }
      if (isModalOpen(scDlg)) { closeModal(scDlg); return; }
      const dr = document.getElementById('finding-drawer');
      if (dr && !dr.hidden) { closeFindingDrawer(); return; }
      const sb = document.getElementById('sidebar');
      if (sb && sb.classList.contains('open')) { setMobileNav(false); return; }
    }
    if (isModalOpen(cmdDlg)) {
      if (e.key === 'ArrowDown') { e.preventDefault(); cmdState.idx = (cmdState.idx + 1) % Math.max(1, cmdState.filtered.length); drawCommandPalette(); }
      else if (e.key === 'ArrowUp') { e.preventDefault(); cmdState.idx = (cmdState.idx - 1 + Math.max(1, cmdState.filtered.length)) % Math.max(1, cmdState.filtered.length); drawCommandPalette(); }
      else if (e.key === 'Enter' && cmdState.filtered[cmdState.idx]) {
        e.preventDefault();
        const chosen = cmdState.filtered[cmdState.idx];
        closeModal(cmdDlg);
        chosen.run();
      }
      return;
    }
    if (e.ctrlKey || e.metaKey || e.altKey) return;
    if (isModalOpen(scDlg)) return;
    if (isTyping(e.target)) {
      if (e.key === 'Escape') e.target.blur();
      return;
    }
    const go = { o: '#/overview', n: '#/new', s: '#/scans', r: '#/reports', t: '#/templates', m: '#/monitor', h: '#/hub', g: '#/topology' }[e.key.toLowerCase()];
    if (go) { e.preventDefault(); location.hash = go; return; }
    if (e.key === '/') {
      const s = app.querySelector('[data-search]:not([hidden]), input[type=search]');
      if (s) { e.preventDefault(); s.focus(); }
      return;
    }
    if (e.key === '?') { e.preventDefault(); openModal(scDlg); return; }
    if (/^[1-5]$/.test(e.key) && state.viewer) { e.preventDefault(); state.viewer.setTabIndex(Number(e.key) - 1); }
  });

  // Wire global shell controls safely
  const bindClick = (id, fn) => { const n = document.getElementById(id); if (n) n.addEventListener('click', fn); };
  bindClick('open-shortcuts', () => openModal(document.getElementById('shortcuts')));
  bindClick('shortcuts-close', () => closeModal(document.getElementById('shortcuts')));
  bindClick('open-cmd', openCommandPalette);
  bindClick('theme-toggle', toggleTheme);
  bindClick('sidebar-theme', () => { toggleTheme(); setMobileNav(false); });
  bindClick('nav-toggle', () => setMobileNav(!document.getElementById('sidebar').classList.contains('open')));
  bindClick('nav-close', () => setMobileNav(false));
  bindClick('nav-scrim', () => setMobileNav(false));
  bindClick('bnav-more', () => setMobileNav(!document.getElementById('sidebar').classList.contains('open')));
  bindClick('drawer-close', closeFindingDrawer);
  bindClick('drawer-scrim', closeFindingDrawer);

  const cmdInpEl = document.getElementById('cmd-input');
  if (cmdInpEl) cmdInpEl.addEventListener('input', () => { cmdState.idx = 0; drawCommandPalette(); });
  for (const id of ['cmd-palette', 'shortcuts']) {
    const dlg = document.getElementById(id);
    if (dlg) dlg.addEventListener('click', (e) => { if (e.target === dlg) closeModal(dlg); });
  }

  window.addEventListener('hashchange', render);
  applyTheme(getInitialTheme());

  // ------------------------------------------------------------------ boot
  function renderAuthGate() {
    const inp = el('input', { type: 'text', placeholder: 'Masukkan API Token (--auth-token)', autocomplete: 'off', spellcheck: 'false' });
    const err = el('div', { class: 'err', hidden: true });
    const form = el('form', { class: 'card stack auth-gate', onsubmit: async (e) => {
      e.preventDefault();
      err.hidden = true;
      setAuthToken(inp.value.trim());
      try {
        state.meta = await api('/api/meta');
        setServerState(true);
        if (!location.hash) location.replace('#/overview');
        render();
        refreshStatus();
      } catch (ex) {
        err.textContent = ex.message || 'Token ditolak.';
        err.hidden = false;
      }
    } },
      el('h2', {}, 'Autentikasi Dashboard'),
      el('p', { class: 'muted small' }, 'Server dijalankan dengan proteksi --auth-token. Masukkan token untuk melanjutkan.'),
      el('div', { class: 'field' }, inp, err),
      btn('Masuk', { kind: 'primary', type: 'submit' }));
    kids(app, form);
    inp.focus();
  }

  (async function boot() {
    try {
      state.meta = await api('/api/meta');
      setServerState(true);
    } catch (e) {
      if (e.status === 401) {
        renderAuthGate();
        return;
      }
      kids(app, el('div', { class: 'page' }, notice('error', e.message)));
      return;
    }
    if (!location.hash) location.replace('#/overview');
    render();
    refreshStatus();
    setInterval(refreshStatus, 3000);
  })();
})();
