/* ReconAI dashboard — Vue 3 (global build), hash routing, live updates over WebSocket. */
const { createApp, reactive, ref, computed, watch, onMounted, onUnmounted, nextTick, h } = Vue;

// ------------------------------------------------------------------ icons
const ICONS = {
  home: '<path d="M3 10.5 12 3l9 7.5V20a1 1 0 0 1-1 1h-5v-6H9v6H4a1 1 0 0 1-1-1z"/>',
  target: '<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="5"/><circle cx="12" cy="12" r="1"/>',
  radar: '<path d="M19.07 4.93A10 10 0 1 0 22 12"/><path d="M16.24 7.76A6 6 0 1 0 18 12"/><path d="M12 12 20 4"/><circle cx="12" cy="12" r="1.5"/>',
  db: '<ellipse cx="12" cy="5" rx="8" ry="3"/><path d="M4 5v14c0 1.7 3.6 3 8 3s8-1.3 8-3V5"/><path d="M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"/>',
  settings: '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1A1.7 1.7 0 0 0 4.6 9a1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z"/>',
  sparkles: '<path d="M12 3l1.9 5.1L19 10l-5.1 1.9L12 17l-1.9-5.1L5 10l5.1-1.9z"/><path d="M19 15l.8 2.2L22 18l-2.2.8L19 21l-.8-2.2L16 18l2.2-.8z"/>',
  play: '<path d="M7 4v16l13-8z"/>', stop: '<rect x="6" y="6" width="12" height="12" rx="1.5"/>',
  skip: '<path d="M5 4l10 8-10 8z"/><path d="M19 5v14"/>', refresh: '<path d="M21 12a9 9 0 1 1-2.6-6.4L21 8"/><path d="M21 3v5h-5"/>',
  plus: '<path d="M12 5v14M5 12h14"/>', x: '<path d="M18 6 6 18M6 6l12 12"/>', check: '<path d="M20 6 9 17l-5-5"/>',
  search: '<circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/>', download: '<path d="M12 3v12"/><path d="m7 10 5 5 5-5"/><path d="M5 21h14"/>',
  trash: '<path d="M3 6h18"/><path d="M8 6V4h8v2"/><path d="M19 6l-1 14H6L5 6"/>', copy: '<rect x="9" y="9" width="12" height="12" rx="2"/><path d="M5 15V5a2 2 0 0 1 2-2h10"/>',
  ext: '<path d="M14 3h7v7"/><path d="M10 14 21 3"/><path d="M21 14v5a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5"/>',
  chev: '<path d="m9 6 6 6-6 6"/>', chevd: '<path d="m6 9 6 6 6-6"/>', loader: '<path d="M21 12a9 9 0 1 1-6.2-8.6"/>',
  globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18"/><path d="M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/>',
  link: '<path d="M10 14a5 5 0 0 0 7 0l3-3a5 5 0 0 0-7-7l-1 1"/><path d="M14 10a5 5 0 0 0-7 0l-3 3a5 5 0 0 0 7 7l1-1"/>',
  zap: '<path d="M13 2 4 14h7l-1 8 9-12h-7z"/>', shield: '<path d="M12 3 4 6v6c0 5 3.5 8 8 9 4.5-1 8-4 8-9V6z"/>',
  logout: '<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><path d="m16 17 5-5-5-5"/><path d="M21 12H9"/>',
  upload: '<path d="M12 21V9"/><path d="m7 14 5-5 5 5"/><path d="M5 3h14"/>', key: '<circle cx="7.5" cy="15.5" r="4.5"/><path d="m10.5 12.5 9-9"/><path d="m17 6 3 3"/>',
  terminal: '<path d="m4 17 6-5-6-5"/><path d="M12 19h8"/>', moon: '<path d="M21 13A9 9 0 1 1 11 3a7 7 0 0 0 10 10z"/>',
  sun: '<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/>',
  book: '<path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20V3H6.5A2.5 2.5 0 0 0 4 5.5z"/><path d="M4 19.5A2.5 2.5 0 0 0 6.5 22H20v-5"/>',
  bot: '<rect x="4" y="8" width="16" height="12" rx="3"/><path d="M12 8V4"/><circle cx="12" cy="3" r="1"/><circle cx="9" cy="14" r="1.2"/><circle cx="15" cy="14" r="1.2"/>',
  send: '<path d="M22 2 11 13"/><path d="M22 2 15 22l-4-9-9-4z"/>', sort: '<path d="M7 4v16M3 16l4 4 4-4"/><path d="M17 20V4M13 8l4-4 4 4"/>',
  bounty: '<circle cx="12" cy="12" r="9"/><path d="M15 9.5c-.5-1-1.6-1.5-3-1.5-1.7 0-3 .9-3 2.2 0 3 6 1.6 6 4.6 0 1.3-1.3 2.2-3 2.2-1.4 0-2.6-.6-3-1.6M12 6v2M12 16v2"/>',
  bug: '<path d="M9 5a3 3 0 0 1 6 0M6 10h12M5 15h14M12 9v11M6 10 3.5 8M18 10l2.5-2M5 15l-2.5 1.5M19 15l2.5 1.5M12 20a5 5 0 0 0 5-5v-3a5 5 0 0 0-10 0v3a5 5 0 0 0 5 5"/>',
};
const Icon = {
  props: { name: String, size: { type: [Number, String], default: 18 }, spin: Boolean },
  setup(p) {
    return () => h('svg', {
      width: p.size, height: p.size, viewBox: '0 0 24 24', fill: 'none', stroke: 'currentColor',
      'stroke-width': 1.9, 'stroke-linecap': 'round', 'stroke-linejoin': 'round', class: p.spin ? 'spin' : null,
      innerHTML: ICONS[p.name] || '',
    });
  },
};

// ------------------------------------------------------------------ store & api
const store = reactive({
  authed: null, route: { name: 'dash', params: {}, query: {} }, toasts: [], tools: [], wordlists: [],
  scans: {}, logs: {}, reports: {}, agentTick: {}, agentStream: {}, wsOk: false, draft: null, settings: null, theme: localStorage.getItem('theme') || 'auto',
});

async function api(method, path, body, raw) {
  const opt = { method, credentials: 'same-origin', headers: {} };
  if (body instanceof FormData) opt.body = body;
  else if (body !== undefined) { opt.headers['content-type'] = 'application/json'; opt.body = JSON.stringify(body); }
  const r = await fetch(path, opt);
  if (r.status === 401 && !path.endsWith('/login')) { store.authed = false; throw new Error('Session expired — please log in'); }
  if (raw) return r;
  const text = await r.text();
  let data; try { data = text ? JSON.parse(text) : null; } catch { data = text; }
  if (!r.ok) throw new Error((data && data.detail && (typeof data.detail === 'string' ? data.detail : JSON.stringify(data.detail))) || `HTTP ${r.status}`);
  return data;
}
function toast(msg, kind = '') {
  const t = { id: Math.random(), msg, kind }; store.toasts.push(t);
  setTimeout(() => { const i = store.toasts.indexOf(t); if (i >= 0) store.toasts.splice(i, 1); }, kind === 'bad' ? 6000 : 3500);
}
async function guard(fn, okMsg) { try { const r = await fn(); if (okMsg) toast(okMsg, 'ok'); return r; } catch (e) { toast(e.message, 'bad'); } }

// ------------------------------------------------------------------ helpers
const fmt = {
  ago(ts) {
    if (!ts) return '—'; const s = Date.now() / 1000 - ts;
    if (s < 60) return 'just now'; if (s < 3600) return Math.floor(s / 60) + 'm ago';
    if (s < 86400) return Math.floor(s / 3600) + 'h ago'; if (s < 86400 * 30) return Math.floor(s / 86400) + 'd ago';
    return new Date(ts * 1000).toLocaleDateString();
  },
  dur(a, b) {
    if (!a) return ''; const s = Math.max(0, Math.round((b || Date.now() / 1000) - a));
    if (s < 60) return s + 's'; if (s < 3600) return Math.floor(s / 60) + 'm ' + (s % 60) + 's';
    return Math.floor(s / 3600) + 'h ' + Math.floor((s % 3600) / 60) + 'm';
  },
  n(v) { return (v || 0).toLocaleString(); },
  date(ts) { return ts ? new Date(ts * 1000).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' }) : ''; },
  sclass(s) { return s ? 's' + String(s)[0] : ''; },
};
const HOT = new Set(['exposure', 'config', 'backup', 'secret', 'secret-in-url', 'database', 'takeover-candidate', 'dir-listing', 'debug', 'sourcemap', 'archive', 'cmd', 'ssrf', 'lfi']);
const WARM = new Set(['admin', 'auth', 'idor', 'redirect', 'xss', 'sqli', 'upload', 'graphql', 'api-docs', 'internal', 'interesting-host', 'interesting-title', 'auth-required', 'forbidden', 'server-error', 'cname-3rdparty', 'data-export', 'ssrf-redirect-path', 'log']);
['sev-critical', 'sev-high', 'secret', 'sqli', 'xss', 'takeover', 'vulnerable-js'].forEach((t) => HOT.add(t));
['sev-medium', 'cors', 'crlf', 'nuclei'].forEach((t) => WARM.add(t));
const tagClass = (t) => HOT.has(t) ? 'hot' : WARM.has(t) ? 'warm' : ['api', 'js', 'params', 'json', 'sev-low', 'graphql', 'waf'].includes(t) ? 'cool' : '';
const SEV_BADGE = { critical: 'bad', high: 'bad', medium: 'warn', low: 'info', info: '' };
const STATUS_BADGE = { running: 'accent', queued: 'info', completed: 'ok', failed: 'bad', stopped: 'warn', interrupted: 'warn', cancelled: 'warn', skipped: 'warn', pending: '',
  testing: 'accent', recon: 'accent', thinking: 'accent', executing: 'accent', awaiting_approval: 'warn', done: 'ok', proposed: 'warn', approved: 'info', rejected: '', invalid: 'bad' };
const STATUS_TEXT = { awaiting_approval: 'needs approval', thinking: 'AI thinking', executing: 'executing', testing: 'testing', recon: 'AI recon' };
const LIVE_SCAN = ['running', 'queued', 'testing', 'recon'];
const STAGE_OF = { roots: 1, hosts: 2, live: 3, js: 4 };
const STAGE_NAME = { 1: 'Stage 1 · Discovery', 2: 'Stage 2 · Probing', 3: 'Stage 3 · Crawling, APIs & fingerprinting', 4: 'Stage 4 · JavaScript analysis' };
const KIND_LABEL = { live: 'Live hosts', subdomain: 'Subdomains', url: 'URLs', fuzz: 'Fuzz hits', param: 'Parameters', finding: 'Findings' };
const md = (s) => DOMPurify.sanitize(marked.parse(s || '', { gfm: true, breaks: false }));
const copy = (text) => navigator.clipboard.writeText(text).then(() => toast('Copied to clipboard', 'ok'), () => toast('Copy failed', 'bad'));

// ------------------------------------------------------------------ router
function parseRoute() {
  const raw = location.hash.replace(/^#/, '') || '/';
  const [path, qs] = raw.split('?');
  const query = Object.fromEntries(new URLSearchParams(qs || ''));
  const seg = path.split('/').filter(Boolean).map(decodeURIComponent);
  let r = { name: 'dash', params: {}, query };
  if (seg[0] === 'programs' && seg[1]) r = { name: 'program', params: { handle: seg[1] }, query };
  else if (seg[0] === 'programs') r = { name: 'programs', params: {}, query };
  else if (seg[0] === 'new') r = { name: 'new', params: {}, query };
  else if (seg[0] === 'scans' && seg[1]) r = { name: 'scan', params: { id: +seg[1] }, query };
  else if (seg[0] === 'scans') r = { name: 'scans', params: {}, query };
  else if (seg[0] === 'results') r = { name: 'results', params: {}, query };
  else if (seg[0] === 'settings') r = { name: 'settings', params: {}, query };
  else if (seg[0] === 'skills') r = { name: 'skills', params: {}, query };
  store.route = r;
  window.scrollTo(0, 0);
}
const go = (path) => { location.hash = path; };
window.addEventListener('hashchange', parseRoute);

// ------------------------------------------------------------------ websocket
let ws, wsTimer;
function connectWS() {
  clearTimeout(wsTimer);
  if (!store.authed) return;
  ws = new WebSocket((location.protocol === 'https:' ? 'wss://' : 'ws://') + location.host + '/ws');
  ws.onopen = () => { store.wsOk = true; };
  ws.onclose = (e) => { store.wsOk = false; if (e.code === 4401) { store.authed = false; return; } wsTimer = setTimeout(connectWS, 2500); };
  ws.onmessage = (ev) => {
    const m = JSON.parse(ev.data);
    if (m.type === 'scan') {
      const prev = store.scans[m.scan.id] || {};
      store.scans[m.scan.id] = { ...prev, ...m.scan, steps: m.steps };
      if (['completed', 'failed', 'stopped'].includes(m.scan.status) && prev.status === 'running') {
        toast(`Scan #${m.scan.id} ${m.scan.status}`, m.scan.status === 'completed' ? 'ok' : 'bad');
      }
    } else if (m.type === 'log') {
      const key = m.scan_id + ':' + m.step_id;
      const arr = store.logs[key] || (store.logs[key] = []);
      arr.push(...m.lines); if (arr.length > 800) arr.splice(0, arr.length - 800);
    } else if (m.type === 'found') {
      const s = store.scans[m.scan_id];
      if (s && s.steps) { const st = s.steps.find((x) => x.id === m.step_id); if (st) st.found = m.found; }
    } else if (m.type === 'agent') {
      store.agentTick[m.scan_id] = (store.agentTick[m.scan_id] || 0) + 1;
      if (m.status === 'awaiting_approval') toast(`Scan #${m.scan_id}: the AI proposed actions — your approval is needed`, 'ok');
      if (m.note) toast(m.note, 'bad');
      const s = store.scans[m.scan_id];
      if (s && m.status) s.agent = { ...(s.agent || {}), status: m.status };
    } else if (m.type === 'agent_stream') {
      store.agentStream[m.scan_id] = m.done ? null : m;
    } else if (m.type === 'ai') {
      store.reports[m.report_id] = { ...(store.reports[m.report_id] || {}), id: m.report_id, status: m.status, content: m.content, error: m.error };
    }
  };
}

// ================================================================== components
const Empty = {
  props: { icon: { type: String, default: 'radar' }, title: String, text: String },
  template: `<div class="empty"><Icon :name="icon" :size="34"/><h3>{{title}}</h3><div v-if="text">{{text}}</div><div style="margin-top:14px"><slot/></div></div>`,
};
const StatusBadge = {
  props: { s: String },
  template: `<span class="badge" :class="cls"><span v-if="['running','testing','recon','thinking','executing'].includes(s)" class="dot live"></span>{{STATUS_TEXT[s] || s}}</span>`,
  computed: { cls() { return STATUS_BADGE[this.s] || ''; } },
  setup() { return { STATUS_TEXT }; },
};

// ------------------------------------------------------------------ login
const LoginView = {
  setup() {
    const pw = ref(''), busy = ref(false), err = ref('');
    const submit = async () => {
      busy.value = true; err.value = '';
      try { await api('POST', '/api/login', { password: pw.value }); store.authed = true; connectWS(); }
      catch (e) { err.value = e.message; } finally { busy.value = false; }
    };
    return { pw, busy, err, submit };
  },
  template: `<div class="login"><form class="card" @submit.prevent="submit">
    <div class="brand" style="padding:0 0 18px"><div class="logo"><Icon name="radar"/></div>ReconAI</div>
    <h1 style="margin-bottom:4px">Welcome back</h1><div class="muted" style="margin-bottom:20px">Sign in to your recon platform.</div>
    <label class="field"><span>Password</span><input type="password" v-model="pw" autofocus autocomplete="current-password"></label>
    <div v-if="err" class="small" style="color:var(--bad);margin-top:8px">{{err}}</div>
    <button class="btn primary block" style="margin-top:16px" :disabled="busy || !pw"><Icon v-if="busy" name="loader" spin/>Sign in</button>
  </form></div>`,
};

// ------------------------------------------------------------------ dashboard
// ------------------------------------------------------------------ AI cost (Model Router)
const usd = (v) => v == null ? '—' : '$' + Number(v).toFixed(Number(v) >= 1 ? 2 : Number(v) < 0.01 ? 5 : 4);
const tok = (n) => n == null ? '0' : (n >= 1e6 ? (n / 1e6).toFixed(2) + 'M' : n >= 1e3 ? (n / 1e3).toFixed(1) + 'k' : String(n));
const AiCostCard = {
  setup() {
    const c = ref(null);
    const load = async () => { c.value = await api('GET', '/api/ai/costs').catch(() => null); };
    onMounted(load);
    const share = computed(() => { const t = c.value; if (!t || !t.total) return 0; return ((t.by_tier.pro || {}).cost || 0) / t.total * 100; });
    const maxDay = computed(() => Math.max(0.000001, ...((c.value && c.value.trend) || []).map((d) => d.cost)));
    return { c, usd, tok, share, maxDay, load };
  },
  template: `<div class="card" v-if="c"><div class="card-head"><h2>AI spend</h2><span class="small muted">{{c.mode==='economical'?'Economical':'Automatic'}} mode</span></div>
    <div class="card-body stack">
      <div class="grid g3" style="gap:10px">
        <div><div class="small muted">Total</div><b>{{usd(c.total)}}</b><div class="small faint">{{usd(c.actual)}} actual</div></div>
        <div><div class="small muted">Avg / scan</div><b>{{usd(c.avg_per_scan)}}</b><div class="small faint">{{c.scans}} scans<span v-if="c.outside_scans > 0"> · {{usd(c.outside_scans)}} outside scans</span></div></div>
        <div><div class="small muted">Calls</div><b>{{c.calls}}</b><div class="small faint">{{tok(c.cached_tokens)}} cached tok</div></div></div>
      <div><div class="row small"><span>Flash {{usd((c.by_tier.flash||{}).cost)}} · {{(c.by_tier.flash||{}).calls||0}} calls</span><span class="spacer"></span><span>Pro {{usd((c.by_tier.pro||{}).cost)}} · {{(c.by_tier.pro||{}).calls||0}} calls</span></div>
        <div class="progress" style="margin-top:4px"><div :style="{width:(100-share)+'%'}"></div></div></div>
      <div v-if="c.trend && c.trend.length"><div class="small muted">Daily cost (30 days)</div>
        <div class="row" style="align-items:flex-end;gap:3px;height:48px;margin-top:4px"><div v-for="d in c.trend" :key="d.day" :title="d.day+': '+usd(d.cost)+' (Pro '+usd(d.pro)+')'" :style="{flex:1,height:Math.max(3,d.cost/maxDay*48)+'px',background:'var(--accent)',opacity:.75,borderRadius:'2px'}"></div></div></div>
      <div v-if="c.by_stage.length" class="small"><span class="muted">By stage:</span> <span v-for="x in c.by_stage" :key="x.stage" class="tag">{{x.stage}} {{usd(x.cost)}}</span></div>
      <div v-if="c.top_operations.length" class="small"><span class="muted">Top operations:</span> <span v-for="x in c.top_operations.slice(0,5)" :key="x.operation" class="tag">{{x.operation}} {{usd(x.cost)}}</span></div>
    </div></div>`,
};
const ScanCostPanel = {
  props: { scanId: Number },
  setup(props) {
    const c = ref(null), showCalls = ref(false);
    const load = async () => { c.value = await api('GET', `/api/scans/${props.scanId}/costs`).catch(() => null); };
    onMounted(load); const iv = setInterval(load, 8000); onUnmounted(() => clearInterval(iv));
    const pct = computed(() => c.value && c.value.budget ? Math.min(100, c.value.totals.total / c.value.budget * 100) : 0);
    return { c, usd, tok, pct, showCalls, load, fmt };
  },
  template: `<div class="card" v-if="c"><div class="card-head"><div><h2>AI cost</h2><div class="small muted">Every AI request of this scan, with the model the router chose and why. Actual = charged by OpenRouter; estimate = from configured pricing.</div></div>
      <button class="btn ghost sm icon" @click="load"><Icon name="refresh" :size="14"/></button></div>
    <div class="card-body stack">
      <div class="grid g4" style="gap:10px">
        <div><div class="small muted">Total</div><b>{{usd(c.totals.total)}}</b><div class="small faint">{{usd(c.totals.actual)}} actual<span v-if="c.totals.estimated_only"> · {{usd(c.totals.estimated_only)}} est.</span></div></div>
        <div><div class="small muted">Flash</div><b>{{usd(c.by_tier.flash.cost)}}</b><div class="small faint">{{c.by_tier.flash.calls}} call{{c.by_tier.flash.calls===1?'':'s'}}</div></div>
        <div><div class="small muted">Pro</div><b>{{usd(c.by_tier.pro.cost)}}</b><div class="small faint">{{c.by_tier.pro.calls}} / {{c.pro_max_calls}} calls</div></div>
        <div><div class="small muted">Tokens</div><b>{{tok(c.totals.prompt_tokens)}} in / {{tok(c.totals.completion_tokens)}} out</b><div class="small faint">{{tok(c.totals.cached_tokens)}} cached · {{c.totals.cache_hits}} cache hits</div></div></div>
      <div v-if="c.budget"><div class="row small"><span>Budget {{usd(c.totals.total)}} of {{usd(c.budget)}}</span><span class="spacer"></span><span class="muted">{{c.mode==='economical'?'Economical':'Automatic'}} mode</span></div>
        <div class="progress" style="margin-top:4px"><div :style="{width:pct+'%', background: pct>=100?'var(--bad)':pct>=80?'var(--warn)':''}"></div></div></div>
      <div class="small"><span class="muted">By stage:</span> <span v-for="(v,k) in c.by_stage" :key="k" class="tag">{{k}} {{usd(v)}}</span>
        <span class="muted" style="margin-left:8px">By operation:</span> <span v-for="(v,k) in c.by_operation" :key="k" class="tag">{{k}} {{usd(v)}}</span></div>
      <div v-if="c.pro_calls.length"><div class="step-group">Pro usage — why it was needed</div>
        <div v-for="p in c.pro_calls" :key="p.id" class="small" style="padding:4px 0"><span class="badge warn">{{p.escalation?'escalation':p.operation}}</span> turn {{p.turn||'—'}} · {{usd(p.cost)}} — {{p.reason}}<span v-if="p.fallback" class="muted"> (fallback: {{p.fallback}})</span></div></div>
      <div v-if="c.incidents && c.incidents.length"><div class="step-group">Errors and fallbacks</div>
        <div v-for="(n,i) in c.incidents" :key="'i'+i" class="small" style="padding:3px 0"><span class="badge" :class="n.kind==='error'?'bad':'warn'">{{n.kind}}</span> {{n.tier}} · {{n.model}} — {{n.detail}}</div></div>
      <div v-if="c.notes.length"><div class="step-group">Skipped, declined or deferred</div>
        <div v-for="(n,i) in c.notes" :key="i" class="small" style="padding:3px 0"><span class="badge">{{n.status}}</span> {{n.reason}}</div></div>
      <div><a style="cursor:pointer" class="small" @click="showCalls=!showCalls">{{showCalls?'Hide':'Show'}} request log ({{c.calls.length}})</a>
        <div v-if="showCalls" style="overflow:auto;margin-top:6px"><table class="tbl small"><thead><tr><th>#</th><th>Turn</th><th>Stage</th><th>Operation</th><th>Model</th><th>In/Out (cached)</th><th>Cost</th><th>Reason</th></tr></thead>
          <tbody><tr v-for="r in c.calls" :key="r.id"><td>{{r.id}}</td><td>{{r.turn||''}}</td><td>{{r.stage}}</td><td>{{r.operation}}<span v-if="r.escalation" class="badge warn" style="margin-left:4px">esc</span><span v-if="r.cache_hit" class="badge ok" style="margin-left:4px">cache</span><span v-if="r.status!=='ok'" class="badge" style="margin-left:4px">{{r.status}}</span></td>
            <td class="mono">{{r.tier}}</td><td>{{tok(r.prompt_tokens)}}/{{tok(r.completion_tokens)}} ({{tok(r.cached_tokens)}})</td>
            <td>{{r.cost_actual!=null?usd(r.cost_actual):(r.cost_estimated!=null?usd(r.cost_estimated)+' est':'—')}}</td><td style="max-width:420px">{{r.reason}}</td></tr></tbody></table></div></div>
    </div></div>`,
};
const AiCostSettings = {
  setup() {
    const s = ref(null), f = reactive({}), pricing = ref({}), refreshing = ref(false), edit = reactive({ model: '', prompt: '', completion: '', cache: '' });
    const load = async () => {
      s.value = await api('GET', '/api/settings').catch(() => null);
      if (s.value) Object.assign(f, { ai_cost_mode: s.value.ai_cost_mode, ai_scan_budget_usd: s.value.ai_scan_budget_usd, ai_budget_warn_pct: s.value.ai_budget_warn_pct,
        ai_pro_max_calls: s.value.ai_pro_max_calls, ai_pro_budget_usd: s.value.ai_pro_budget_usd, ai_cache_enabled: s.value.ai_cache_enabled, model_escalation: s.value.model_escalation });
      const c = await api('GET', '/api/ai/costs').catch(() => null); if (c) pricing.value = c.pricing || {};
    };
    onMounted(load);
    const save = async () => { await guard(() => api('PUT', '/api/settings', { ...f, ai_scan_budget_usd: +f.ai_scan_budget_usd, ai_pro_budget_usd: +f.ai_pro_budget_usd, ai_budget_warn_pct: +f.ai_budget_warn_pct, ai_pro_max_calls: +f.ai_pro_max_calls }), 'Cost settings saved'); load(); };
    const refresh = async () => { refreshing.value = true; const r = await guard(() => api('POST', '/api/ai/pricing/refresh')); refreshing.value = false; if (r) { pricing.value = r.pricing || {}; toast(r.message, r.ok ? 'ok' : 'bad'); } };
    const saveManual = async () => { const r = await guard(() => api('PUT', '/api/ai/pricing', { model: edit.model, prompt_per_m: +edit.prompt, completion_per_m: +edit.completion, cache_per_m: edit.cache === '' ? null : +edit.cache }), 'Manual price saved'); if (r) { pricing.value = r.pricing; edit.model = ''; } };
    const reset = async (m) => { const r = await guard(() => api('DELETE', '/api/ai/pricing/' + m), 'Reset to OpenRouter pricing'); if (r) pricing.value = r.pricing || {}; };
    const pm = (v) => v == null ? '—' : '$' + (v * 1e6).toFixed(3);
    return { s, f, pricing, refresh, refreshing, save, edit, saveManual, reset, pm, fmt };
  },
  template: `<div class="card" v-if="s"><div class="card-head"><h2>AI costs &amp; routing</h2></div>
    <div class="card-body stack">
      <div class="small muted">Flash handles most work. Pro is used only for conflicting evidence, high-impact findings, complex CVEs, Flash escalations and final assessments — within the limits below.</div>
      <label class="field"><span>Mode</span><select v-model="f.ai_cost_mode"><option value="auto">Automatic — balance cost and analysis quality</option><option value="economical">Economical — strongly prefer Flash</option></select></label>
      <div class="grid g2" style="gap:10px">
        <label class="field"><span>Max AI budget per scan (USD, 0 = no limit)</span><input type="number" min="0" step="0.05" v-model="f.ai_scan_budget_usd"></label>
        <label class="field"><span>Warn at (% of budget)</span><input type="number" min="0" max="100" v-model="f.ai_budget_warn_pct"></label>
        <label class="field"><span>Pro calls per scan (0 = never use Pro)</span><input type="number" min="0" max="100" v-model="f.ai_pro_max_calls"></label>
        <label class="field"><span>Pro budget per scan (USD, 0 = no separate cap)</span><input type="number" min="0" step="0.05" v-model="f.ai_pro_budget_usd"></label></div>
      <label class="check"><input type="checkbox" v-model="f.model_escalation"><span class="small">Let Flash escalate a hard question to Pro (limited, needs new evidence each time)</span></label>
      <label class="check"><input type="checkbox" v-model="f.ai_cache_enabled"><span class="small">Reuse answers for identical requests (24 h cache)</span></label>
      <div class="hint">When the budget is reached the AI pauses — results are kept, the scan is not marked finished, and the unfinished work is listed. Raise the budget and send a message to resume.</div>
      <div><button class="btn primary" @click="save">Save</button></div>
      <div class="cat" style="margin-top:6px">Model pricing (per 1M tokens)</div>
      <table class="tbl small"><thead><tr><th>Model</th><th>Input</th><th>Cached input</th><th>Output</th><th>Source</th><th></th></tr></thead>
        <tbody><tr v-for="(p,m) in pricing" :key="m"><td class="mono">{{m}}</td><td>{{pm(p.prompt)}}<span v-if="p.overrides && p.overrides.length" class="faint" title="Time-of-day pricing applies"> *</span></td><td>{{pm(p.cache_read)}}</td><td>{{pm(p.completion)}}</td>
          <td>{{p.source}}<span class="faint" v-if="p.fetched"> · {{fmt.ago(p.fetched)}}</span></td><td><button v-if="p.source==='manual'" class="btn ghost sm" @click="reset(m)">Reset</button></td></tr></tbody></table>
      <div class="hint">Actual charged cost comes from OpenRouter on every request; these prices are only used for estimates when OpenRouter returns no cost. * = time-of-day pricing.</div>
      <div class="row wrap"><button class="btn" :disabled="refreshing" @click="refresh"><Icon name="refresh" :size="14" :spin="refreshing"/>Refresh from OpenRouter</button></div>
      <div class="grid g4" style="gap:8px"><input v-model="edit.model" placeholder="model id"><input v-model="edit.prompt" placeholder="$ in /1M"><input v-model="edit.completion" placeholder="$ out /1M"><input v-model="edit.cache" placeholder="$ cached /1M"></div>
      <div><button class="btn sm" :disabled="!edit.model || edit.prompt==='' || edit.completion===''" @click="saveManual">Save manual price</button></div>
    </div></div>`,
};

const DashView = {
  components: { AiCostCard },
  setup() {
    const d = ref(null);
    const load = async () => { d.value = await guard(() => api('GET', '/api/dashboard')); (d.value?.recent || []).forEach((s) => { store.scans[s.id] = s; }); };
    onMounted(load);
    const recent = computed(() => Object.values(store.scans).sort((a, b) => b.id - a.id).slice(0, 8));
    const running = computed(() => Object.values(store.scans).filter((s) => LIVE_SCAN.includes(s.status)));
    return { d, recent, running, fmt, go, KIND_LABEL };
  },
  template: `<div class="page">
    <div class="page-head"><div><h1>Dashboard</h1><div class="sub">Your recon at a glance.</div></div>
      <a class="btn primary" href="#/programs"><Icon name="plus"/>New scan</a></div>
    <div v-if="d && (!d.h1_configured || !d.ai_configured)" class="banner">
      <Icon name="key"/><div style="flex:1;min-width:200px"><b>Finish setup.</b>
        <span class="muted"> {{ !d.h1_configured ? 'Connect your HackerOne account' : '' }}{{ !d.h1_configured && !d.ai_configured ? ' and ' : '' }}{{ !d.ai_configured ? 'add your OpenRouter API key and model for the AI phase' : '' }}.</span></div>
      <a class="btn sm primary" href="#/settings">Open settings</a></div>
    <a v-for="a in (d && d.approvals) || []" :key="a.scan_id" class="banner" :href="'#/scans/'+a.scan_id" style="color:inherit;text-decoration:none">
      <Icon name="bot"/><div style="flex:1;min-width:200px"><b>{{a.n}} AI proposal{{a.n>1?'s':''}} (recon requests or tests) waiting for approval</b><span class="muted"> · #{{a.scan_id}} {{a.name}}</span></div>
      <span class="btn sm primary">Review</span></a>
    <div class="grid g4" v-if="d">
      <div class="card stat"><div class="k">Programs</div><div class="v">{{fmt.n(d.programs)}}</div></div>
      <div class="card stat"><div class="k">Scans</div><div class="v">{{fmt.n(d.scans)}}</div></div>
      <div class="card stat"><div class="k">Live hosts</div><div class="v">{{fmt.n(d.totals.live)}}</div></div>
      <div class="card stat"><div class="k">URLs collected</div><div class="v">{{fmt.n(d.totals.url)}}</div></div>
      <div class="card stat" v-if="d.totals.finding"><div class="k">Tool findings</div><div class="v">{{fmt.n(d.totals.finding)}}</div></div>
    </div>
    <div class="cols" style="margin-top:18px">
      <div class="card">
        <div class="card-head"><h2>Recent scans</h2><a href="#/scans" class="small">View all</a></div>
        <div v-if="!recent.length"><Empty title="No scans yet" text="Pick a program, choose scope and tools, and launch your first scan."><a class="btn primary" href="#/programs">Browse programs</a></Empty></div>
        <a v-for="s in recent" :key="s.id" class="list-item" :href="'#/scans/'+s.id">
          <div style="min-width:0;flex:1"><div class="ellipsis" style="font-weight:600">#{{s.id}} · {{s.name}}</div>
            <div class="small muted ellipsis">{{s.program_name || s.program || 'No program'}} · {{fmt.ago(s.created)}}<span v-if="s.started"> · {{fmt.dur(s.started, s.finished)}}</span></div></div>
          <div class="hide-sm small muted" style="text-align:right">
            <span v-for="(n,k) in (s.counts||{})" :key="k" style="margin-left:10px" v-show="k!=='param'">{{fmt.n(n)}} {{k}}</span></div>
          <StatusBadge :s="s.status"/></a>
      </div>
      <div class="stack">
        <div class="card" v-if="running.length"><div class="card-head"><h2>Running now</h2><span class="badge accent">{{running.length}}</span></div>
          <a v-for="s in running" :key="s.id" class="list-item" :href="'#/scans/'+s.id" style="display:block">
            <div class="row"><span class="ellipsis" style="flex:1;font-weight:600">#{{s.id}} {{s.name}}</span><span class="small muted">{{fmt.dur(s.started)}}</span></div>
            <div class="small muted" style="margin:4px 0 8px">{{(s.steps||[]).find(x=>x.status==='running')?.tool || 'queued'}}</div>
            <div class="progress"><div :style="{width: ((s.steps||[]).filter(x=>!['pending','running'].includes(x.status)).length / Math.max(1,(s.steps||[]).length) * 100)+'%'}"></div></div></a>
        </div>
        <AiCostCard/>
        <div class="card" v-if="d"><div class="card-head"><h2>Tools</h2><span class="small muted">{{d.tools.filter(t=>t.available).length}}/{{d.tools.length}} ready</span></div>
          <template v-for="sec in [['recon','Recon'],['testing','Testing (AI test plans only)']]" :key="sec[0]"><div class="step-group">{{sec[1]}}</div>
          <div class="list-item" v-for="t in d.tools.filter(x=>x.phase===sec[0])" :key="t.id" style="padding:9px 18px">
            <span class="dot" :class="t.available?'ok':'bad'"></span><b style="flex:1">{{t.name}}</b><span class="small muted">{{t.category}}</span></div></template>
        </div>
      </div>
    </div>
  </div>`,
};

// ------------------------------------------------------------------ programs
const CustomProgramModal = {
  props: { program: Object },
  emits: ['close', 'saved'],
  setup(props, { emit }) {
    const name = ref(props.program?.name || ''), ins = ref(''), outs = ref(''), busy = ref(false);
    if (props.program) {
      ins.value = props.program.scopes.filter((s) => s.in_scope).map((s) => s.identifier).join('\n');
      outs.value = props.program.scopes.filter((s) => !s.in_scope).map((s) => s.identifier).join('\n');
    }
    const save = async () => {
      busy.value = true;
      const body = { name: name.value, in_scope: ins.value.split('\n'), out_scope: outs.value.split('\n') };
      const r = await guard(() => props.program ? api('PUT', `/api/programs/${props.program.handle}/scopes`, body) : api('POST', '/api/programs', body), 'Saved');
      busy.value = false; if (r) emit('saved', r.handle || props.program.handle);
    };
    return { name, ins, outs, busy, save };
  },
  template: `<div class="modal-bg" @click.self="$emit('close')"><div class="modal card">
    <div class="card-head"><h2>{{program ? 'Edit' : 'New'}} custom program</h2><button class="btn ghost icon sm" @click="$emit('close')"><Icon name="x"/></button></div>
    <div class="card-body stack">
      <div class="muted small">For private programs, VDPs or other platforms. Scope works exactly like HackerOne scope.</div>
      <label class="field"><span>Name</span><input v-model="name" placeholder="Acme VDP"></label>
      <label class="field"><span>In scope (one per line)</span><textarea v-model="ins" placeholder="*.acme.com&#10;https://app.acme.io&#10;api.acme.com"></textarea>
        <div class="hint">Use *.domain.com to allow subdomains.</div></label>
      <label class="field"><span>Out of scope (one per line)</span><textarea v-model="outs" placeholder="blog.acme.com&#10;*.corp.acme.com"></textarea></label>
      <div class="row" style="justify-content:flex-end"><button class="btn" @click="$emit('close')">Cancel</button>
        <button class="btn primary" :disabled="busy||!name" @click="save">Save</button></div>
    </div></div></div>`,
};

const ProgramsView = {
  components: { CustomProgramModal },
  setup() {
    const list = ref(null), q = ref(''), filter = ref('all'), syncing = ref(false), modal = ref(false);
    let saved0 = 'newest'; try { saved0 = localStorage.getItem('programSort') || 'newest'; } catch (e) { /* storage blocked */ }
    const sort = ref(saved0);
    watch(sort, (v) => { try { localStorage.setItem('programSort', v); } catch (e) { /* ignore */ } });
    const SORTERS = {
      newest: (a, b) => (a.launched == null) - (b.launched == null) || (b.launched || 0) - (a.launched || 0) || a.name.localeCompare(b.name),
      oldest: (a, b) => (a.launched == null) - (b.launched == null) || (a.launched || 0) - (b.launched || 0) || a.name.localeCompare(b.name),
      name: (a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: 'base' }),
      scanned: (a, b) => (b.last_scan || 0) - (a.last_scan || 0) || a.name.localeCompare(b.name),
    };
    const load = async () => { list.value = await guard(() => api('GET', '/api/programs')) || []; };
    const sync = async () => {
      syncing.value = true;
      const r = await guard(() => api('POST', '/api/programs/sync'));
      if (r) { toast(`Synced ${r.count} programs from HackerOne`, 'ok'); await load(); }
      syncing.value = false;
    };
    onMounted(load);
    const shown = computed(() => (list.value || []).filter((p) => {
      const t = q.value.toLowerCase();
      if (t && !(p.name.toLowerCase().includes(t) || p.handle.toLowerCase().includes(t))) return false;
      if (filter.value === 'bounty' && !p.data.offers_bounties) return false;
      if (filter.value === 'bookmarked' && !p.data.bookmarked) return false;
      if (filter.value === 'scanned' && !p.scan_count) return false;
      if (filter.value === 'custom' && !p.is_custom) return false;
      return true;
    }).sort(SORTERS[sort.value] || SORTERS.newest));
    const saved = (handle) => { modal.value = false; go('/programs/' + handle); };
    return { list, q, filter, syncing, sync, shown, fmt, modal, saved, sort };
  },
  template: `<div class="page">
    <div class="page-head"><div><h1>Programs</h1><div class="sub">Your HackerOne programs and custom targets.</div></div>
      <div class="row"><button class="btn" @click="modal=true"><Icon name="plus"/>Custom</button>
        <button class="btn primary" @click="sync" :disabled="syncing"><Icon name="refresh" :spin="syncing"/>Sync HackerOne</button></div></div>
    <div class="row wrap" style="margin-bottom:16px">
      <div class="search" style="flex:1;min-width:200px"><Icon name="search" :size="16"/><input v-model="q" placeholder="Search programs…"></div>
      <div class="seg"><button v-for="f in ['all','bounty','bookmarked','scanned','custom']" :key="f" :class="{on:filter===f}" @click="filter=f">{{f}}</button></div>
      <label class="sortsel"><Icon name="sort" :size="15"/><select v-model="sort" aria-label="Sort programs">
        <option value="newest">Newest first</option><option value="oldest">Oldest first</option>
        <option value="name">Name A–Z</option><option value="scanned">Recently scanned</option></select></label>
    </div>
    <div v-if="list && list.length" class="small muted" style="margin:-6px 0 12px">{{shown.length}} program{{shown.length===1?'':'s'}} · sorted by {{ {newest:'launch date, newest first', oldest:'launch date, oldest first', name:'name', scanned:'most recent scan'}[sort] }}</div>
    <div v-if="list===null" class="progress indet"><div></div></div>
    <div v-else-if="!list.length" class="card"><Empty icon="target" title="No programs yet" text="Add your HackerOne username and API token in Settings, then sync. Or create a custom program.">
      <div class="row" style="justify-content:center"><a class="btn" href="#/settings">Settings</a><button class="btn primary" @click="sync">Sync now</button></div></Empty></div>
    <div v-else class="grid g3">
      <a v-for="p in shown" :key="p.handle" class="card prog" :href="'#/programs/'+encodeURIComponent(p.handle)">
        <div class="row"><img v-if="p.data.profile_picture" class="pic" :src="p.data.profile_picture" referrerpolicy="no-referrer" loading="lazy" alt="">
          <div v-else class="pic">{{p.name.slice(0,1).toUpperCase()}}</div>
          <div style="min-width:0;flex:1"><div class="name ellipsis">{{p.name}}</div><div class="small muted ellipsis">{{p.handle}}</div></div></div>
        <div class="row wrap" style="gap:6px">
          <span v-if="p.is_custom" class="badge">custom</span>
          <span v-if="p.data.offers_bounties" class="badge ok"><Icon name="bounty" :size="12"/>bounty</span>
          <span v-else-if="!p.is_custom" class="badge">VDP</span>
          <span v-if="p.data.bookmarked" class="badge accent">bookmarked</span>
          <span v-if="p.data.submission_state && p.data.submission_state!=='open'" class="badge warn">{{p.data.submission_state}}</span>
          <span v-if="p.data.gold_standard_safe_harbor" class="badge info">safe harbor</span>
        </div>
        <div class="small muted row"><span>{{p.scope_count ? p.scope_count+' in-scope assets' : 'scope not loaded'}}</span><span class="spacer"></span>
          <span v-if="p.scan_count">{{p.scan_count}} scans · {{fmt.ago(p.last_scan)}}</span></div>
        <div class="small faint row" style="margin-top:-4px"><span :title="p.launched ? new Date(p.launched*1000).toLocaleString() : ''">{{p.launched ? (p.is_custom ? 'Created ' : 'Launched ') + fmt.date(p.launched) : 'Launch date unknown'}}</span></div>
      </a>
    </div>
    <div v-if="list && list.length && !shown.length" class="card"><Empty icon="search" title="Nothing matches"/></div>
    <CustomProgramModal v-if="modal" @close="modal=false" @saved="saved"/>
  </div>`,
};

// ------------------------------------------------------------------ results explorer
const ResultsExplorer = {
  props: { scanId: Number, program: String, distinct: Boolean, initialKind: String, initialTags: Array },
  setup(props) {
    const kind = ref(props.initialKind || 'live'), q = ref(''), tags = ref([...(props.initialTags || [])]), status = ref(''), source = ref(''),
      sort = ref('newest'), page = ref(0), per = 50, data = ref(null), loading = ref(false), sel = ref(new Set()), expanded = ref(null);
    let timer;
    const params = () => {
      const p = new URLSearchParams();
      if (props.scanId) p.set('scan_id', props.scanId);
      if (props.program) p.set('program', props.program);
      if (kind.value) p.set('kind', kind.value);
      if (q.value) p.set('q', q.value);
      if (tags.value.length) p.set('tag', tags.value.join(','));
      if (status.value) p.set('status', status.value);
      if (source.value) p.set('source', source.value);
      return p;
    };
    const load = async () => {
      loading.value = true;
      const p = params(); p.set('sort', sort.value); p.set('limit', per); p.set('offset', page.value * per);
      if (props.distinct) p.set('distinct', 'true');
      data.value = await guard(() => api('GET', '/api/results?' + p.toString()));
      loading.value = false;
    };
    const reload = () => { page.value = 0; sel.value = new Set(); load(); };
    watch([kind, tags, status, source, sort], () => { reload(); }, { deep: true });
    watch(q, () => { clearTimeout(timer); timer = setTimeout(reload, 300); });
    watch(() => [props.scanId, props.program], reload);
    onMounted(load);
    // live refresh while a scan is producing results
    const iv = setInterval(() => {
      const s = props.scanId && store.scans[props.scanId];
      if (s && s.status === 'running' && page.value === 0 && !q.value) load();
    }, 4000);
    onUnmounted(() => clearInterval(iv));
    const toggleTag = (t) => { const i = tags.value.indexOf(t); i >= 0 ? tags.value.splice(i, 1) : tags.value.push(t); };
    const toggle = (v) => { const s = new Set(sel.value); s.has(v) ? s.delete(v) : s.add(v); sel.value = s; };
    const allOnPage = computed(() => data.value && data.value.items.length && data.value.items.every((i) => sel.value.has(i.value)));
    const toggleAll = () => { const s = new Set(sel.value); if (allOnPage.value) data.value.items.forEach((i) => s.delete(i.value)); else data.value.items.forEach((i) => s.add(i.value)); sel.value = s; };
    const exportUrl = (fmtx) => { const p = params(); p.set('format', fmtx); return '/api/results/export?' + p.toString(); };
    const scanSelected = () => {
      const targets = [...sel.value].filter((v) => /^https?:\/\//.test(v) || /^[a-z0-9.-]+\.[a-z]{2,}$/i.test(v));
      if (!targets.length) return toast('Select hosts or URLs to scan', 'bad');
      const s = props.scanId && store.scans[props.scanId];
      store.draft = { program: props.program || (s && s.program) || null, targets };
      go('/new');
    };
    const kinds = ['live', 'subdomain', 'url', 'fuzz', 'param', 'finding'];
    const val = (r) => r.kind === 'finding' ? ((r.data && r.data.url) || r.value) : r.value;
    return { kind, q, tags, status, source, sort, page, per, data, loading, sel, toggleTag, toggle, toggleAll, allOnPage,
      exportUrl, scanSelected, kinds, KIND_LABEL, fmt, tagClass, copy, expanded, load, SEV_BADGE, val };
  },
  template: `<div class="card">
    <div class="card-head" style="gap:12px">
      <div class="seg"><button v-for="k in kinds" :key="k" :class="{on:kind===k}" @click="kind=k">{{KIND_LABEL[k]}}<span class="n">{{fmt.n(data?.facets.kinds[k])}}</span></button></div>
      <div class="row" style="gap:6px">
        <a class="btn sm" :href="exportUrl('csv')"><Icon name="download" :size="15"/>CSV</a>
        <a class="btn sm" :href="exportUrl('json')">JSON</a><a class="btn sm" :href="exportUrl('txt')">TXT</a></div>
    </div>
    <div class="card-body" style="padding-bottom:8px">
      <div class="row wrap">
        <div class="search" style="flex:1;min-width:220px"><Icon name="search" :size="16"/><input v-model="q" placeholder="Search value, title, tech… (prefix - to exclude)"></div>
        <select v-model="status" style="width:auto" v-if="data && data.facets.status.length"><option value="">Any status</option>
          <option v-for="s in ['2xx','3xx','4xx','5xx']" :key="s" :value="s">{{s}}</option>
          <option v-for="s in data.facets.status" :key="s.status" :value="String(s.status)">{{s.status}} ({{s.n}})</option></select>
        <select v-model="source" style="width:auto" v-if="data && data.facets.sources.length>1"><option value="">All tools</option>
          <option v-for="s in data.facets.sources" :key="s.source" :value="s.source">{{s.source}} ({{s.n}})</option></select>
        <select v-model="sort" style="width:auto"><option value="newest">Newest</option><option value="value">A–Z</option><option value="status">Status</option><option value="length">Size</option><option value="host">Host</option></select>
      </div>
      <div v-if="data && data.facets.tags.length" style="margin-top:10px">
        <span v-for="[t,n] in data.facets.tags" :key="t" class="tag" :class="[tagClass(t), {on: tags.includes(t)}]" @click="toggleTag(t)">{{t}} {{n}}</span>
        <a v-if="tags.length" class="small" style="margin-left:6px;cursor:pointer" @click="tags=[]">clear</a>
      </div>
    </div>
    <div v-if="sel.size" class="row wrap" style="padding:8px 18px;background:var(--accent-bg);gap:8px">
      <b>{{sel.size}} selected</b><span class="spacer"></span>
      <button class="btn sm" @click="copy([...sel].join('\\n'))"><Icon name="copy" :size="14"/>Copy</button>
      <button class="btn sm primary" @click="scanSelected"><Icon name="play" :size="14"/>Scan selected</button>
      <button class="btn sm ghost" @click="sel=new Set()">Clear</button>
    </div>
    <div v-if="loading && !data" class="progress indet"><div></div></div>
    <div v-if="data && !data.items.length"><Empty icon="db" :title="'No ' + KIND_LABEL[kind].toLowerCase()" text="Nothing here yet for these filters."/></div>
    <template v-if="data && data.items.length">
      <div class="table-wrap rtable"><table>
        <thead><tr><th style="width:30px"><input type="checkbox" :checked="allOnPage" @change="toggleAll"></th>
          <th v-if="kind==='finding'">Severity</th>
          <th>{{kind==='param' ? 'Parameter' : kind==='finding' ? 'Finding' : 'Value'}}</th>
          <th v-if="['live','fuzz'].includes(kind)">Status</th>
          <th v-if="kind==='live'">Title / Tech</th><th v-if="['live','fuzz'].includes(kind)">Size</th>
          <th v-if="kind==='param'">Example</th>
          <th>Tags</th><th>Source</th></tr></thead>
        <tbody><tr v-for="r in data.items" :key="r.id">
          <td><input type="checkbox" :checked="sel.has(val(r))" @change="toggle(val(r))"></td>
          <td v-if="kind==='finding'"><span class="badge" :class="SEV_BADGE[r.data && r.data.severity]">{{r.data && r.data.severity}}</span></td>
          <td v-if="kind==='finding'" class="v" style="font-family:inherit"><b>{{r.title}}</b>
            <div class="mono small"><a :href="r.data.url" target="_blank" rel="noopener noreferrer">{{r.data.url}}</a></div>
            <div v-if="r.data.evidence" class="small muted break">{{r.data.evidence}}</div></td>
          <td v-else class="v"><a v-if="/^https?:/.test(r.value)" :href="r.value" target="_blank" rel="noopener noreferrer">{{r.value}}</a><span v-else>{{r.value}}</span>
            <div v-if="kind==='live' && r.data" class="small faint" style="font-family:inherit">{{[r.data.webserver, (r.data.a||[]).slice(0,2).join(' '), (r.data.cname||[]).join(' '), r.data.cdn].filter(Boolean).join(' · ')}}</div>
            <div v-if="kind==='fuzz' && r.data && r.data.redirect" class="small faint">→ {{r.data.redirect}}</div></td>
          <td v-if="['live','fuzz'].includes(kind)"><span class="status" :class="fmt.sclass(r.status)">{{r.status}}</span></td>
          <td v-if="kind==='live'" style="max-width:320px"><div class="ellipsis" :title="r.title">{{r.title}}</div><div class="small muted">{{r.tech}}</div></td>
          <td v-if="['live','fuzz'].includes(kind)" class="small muted">{{r.length}}</td>
          <td v-if="kind==='param'" class="v small"><a :href="r.data?.example" target="_blank" rel="noopener noreferrer">{{r.data?.example}}</a></td>
          <td style="max-width:240px"><span v-for="t in (r.tags||'').split(',').filter(Boolean)" :key="t" class="tag" :class="tagClass(t)" @click="toggleTag(t)">{{t}}</span></td>
          <td class="small muted">{{r.source}}</td></tr></tbody></table></div>
      <div class="rcards"><div v-for="r in data.items" :key="r.id" class="rcard">
        <div class="row" style="align-items:flex-start"><input type="checkbox" :checked="sel.has(r.value)" @change="toggle(r.value)" style="margin-top:3px">
          <div style="min-width:0;flex:1"><div v-if="kind==='finding'"><span class="badge" :class="SEV_BADGE[r.data && r.data.severity]">{{r.data && r.data.severity}}</span> <b>{{r.title}}</b>
              <div class="v"><a :href="r.data.url" target="_blank" rel="noopener noreferrer">{{r.data.url}}</a></div><div v-if="r.data.evidence" class="small muted break">{{r.data.evidence}}</div></div>
            <div v-else class="v"><a v-if="/^https?:/.test(r.value)" :href="r.value" target="_blank" rel="noopener noreferrer">{{r.value}}</a><span v-else>{{r.value}}</span></div>
            <div class="small muted" style="margin-top:3px"><span v-if="r.status" class="status" :class="fmt.sclass(r.status)">{{r.status}}</span> {{r.title}} <span v-if="r.tech">· {{r.tech}}</span> <span class="faint">· {{r.source}}</span></div>
            <div v-if="kind==='param'" class="small faint break">{{r.data?.example}}</div>
            <div style="margin-top:4px"><span v-for="t in (r.tags||'').split(',').filter(Boolean)" :key="t" class="tag" :class="tagClass(t)">{{t}}</span></div></div></div>
      </div></div>
      <div class="row" style="padding:12px 18px;border-top:1px solid var(--line)">
        <span class="small muted">{{fmt.n(page*per+1)}}–{{fmt.n(Math.min((page+1)*per, data.total))}} of {{fmt.n(data.total)}}</span><span class="spacer"></span>
        <button class="btn sm" :disabled="page===0" @click="page--;load()">Prev</button>
        <button class="btn sm" :disabled="(page+1)*per>=data.total" @click="page++;load()">Next</button></div>
    </template>
  </div>`,
};

// ------------------------------------------------------------------ AI panel
const AIPanel = {
  props: { scanId: Number, program: String },
  setup(props) {
    const list = ref([]), focus = ref(''), busy = ref(false), open = ref(null);
    const load = async () => {
      const p = props.scanId ? `scan_id=${props.scanId}` : `program=${encodeURIComponent(props.program)}`;
      list.value = await guard(() => api('GET', '/api/ai?' + p)) || [];
      list.value.forEach((r) => { store.reports[r.id] = { ...r, ...(store.reports[r.id] || {}), ...(r.status === 'completed' || r.status === 'failed' ? r : {}) }; });
      if (list.value.length && open.value === null) open.value = list.value[0].id;
    };
    onMounted(load);
    const run = async () => {
      busy.value = true;
      const r = await guard(() => api('POST', '/api/ai', { scan_id: props.scanId || null, program: props.program || null, focus: focus.value || null }));
      busy.value = false;
      if (r) { store.reports[r.id] = { id: r.id, status: 'queued', content: '' }; focus.value = ''; await load(); open.value = r.id; }
    };
    const del = async (id) => { if (!confirm('Delete this analysis?')) return; await guard(() => api('DELETE', '/api/ai/' + id)); open.value = null; load(); };
    const rep = (id) => store.reports[id] || {};
    const suggestions = ['Which targets are most likely to have IDOR?', 'Find SSRF and open redirect candidates', 'What can I do with the 403 hosts?', 'Analyze the JavaScript and API endpoints'];
    return { list, focus, busy, run, open, rep, md, del, fmt, suggestions };
  },
  template: `<div class="stack">
    <div class="card card-body">
      <div class="row" style="margin-bottom:10px"><Icon name="sparkles"/><h2>AI analysis</h2></div>
      <div class="muted small" style="margin-bottom:10px">A one-off written report: the AI reviews the collected {{scanId ? 'scan' : 'program-wide'}} data and returns a prioritized hunting plan (endpoints, parameters, technologies, potential issues). It does not run any tools.</div>
      <textarea v-model="focus" placeholder="Optional: ask something specific, e.g. focus on the API hosts…" style="min-height:60px;font-family:inherit;font-size:14px"></textarea>
      <div class="row wrap" style="margin-top:8px;gap:6px"><span v-for="s in suggestions" :key="s" class="tag" @click="focus=s">{{s}}</span></div>
      <div class="row" style="margin-top:12px"><span class="spacer"></span><button class="btn primary" :disabled="busy" @click="run"><Icon :name="busy?'loader':'sparkles'" :spin="busy"/>Analyze</button></div>
    </div>
    <div v-for="r in list" :key="r.id" class="card">
      <div class="card-head" style="cursor:pointer" @click="open = open===r.id ? -1 : r.id">
        <div style="min-width:0;flex:1"><div class="row"><b>Analysis #{{r.id}}</b><span class="badge" :class="{completed:'ok',failed:'bad',running:'accent',queued:'info'}[rep(r.id).status||r.status]">
          <span v-if="(rep(r.id).status||r.status)==='running'" class="dot live"></span>{{rep(r.id).status||r.status}}</span></div>
          <div class="small muted ellipsis">{{fmt.ago(r.created)}} · {{r.model}}<span v-if="r.focus"> · “{{r.focus}}”</span></div></div>
        <button class="btn ghost sm icon" @click.stop="del(r.id)"><Icon name="trash" :size="15"/></button>
        <Icon :name="open===r.id?'chevd':'chev'"/></div>
      <div v-if="open===r.id" class="card-body">
        <div v-if="rep(r.id).error" class="banner" style="background:var(--bad-bg);border-color:transparent;color:var(--bad)">{{rep(r.id).error}}</div>
        <div v-if="!(rep(r.id).content||r.content) && ['queued','running'].includes(rep(r.id).status||r.status)" class="muted"><Icon name="loader" spin :size="15"/> The AI is reading the recon data…</div>
        <div class="md" :class="{cursor: (rep(r.id).status||r.status)==='running'}" v-html="md(rep(r.id).content || r.content)"></div>
        <div class="row" style="margin-top:12px" v-if="(rep(r.id).content||r.content)"><span class="spacer"></span>
          <button class="btn sm" @click="navigator.clipboard.writeText(rep(r.id).content||r.content)"><Icon name="copy" :size="14"/>Copy markdown</button></div>
      </div>
    </div>
  </div>`,
};


// ------------------------------------------------------------------ AI brain: Analysis ⇄ Recon ⇄ Testing
const SEV = { critical: 'bad', high: 'bad', medium: 'warn', low: 'info', info: '' };
const PRIO = { high: 'bad', medium: 'warn', low: '' };
const AGENT_TEXT = {
  thinking: 'The AI is analyzing…', awaiting_approval: 'Waiting for your approval', executing: 'Running the approved actions…',
  done: 'Finished', failed: 'Stopped with an error', stopped: 'Stopped',
};
const ActionCard = {
  props: { a: Object, canDecide: Boolean, busy: Boolean },
  emits: ['decide'],
  setup(props) {
    const showAll = ref(false), showRecs = ref(false);
    const toolName = (tid) => (store.tools.find((t) => t.id === tid) || {}).name || tid;
    const targets = computed(() => showAll.value ? props.a.targets : props.a.targets.slice(0, 4));
    const res = computed(() => props.a.result || {});
    const plan = computed(() => props.a.plan || {});
    const findings = computed(() => (res.value.records || []).filter((r) => r.kind === 'finding').length);
    return { showAll, showRecs, toolName, targets, res, plan, fmt, tagClass, SEV_BADGE, findings, PRIO };
  },
  template: `<div class="action" :class="a.status">
    <div class="row wrap" style="gap:8px">
      <span class="badge" :class="a.kind==='recon' ? 'info' : 'accent'">{{a.kind==='recon' ? 'Recon request' : 'Test'}} #{{a.id}}</span>
      <b>{{plan.title || toolName(a.tool)}}</b><span v-if="plan.title" class="small muted">{{toolName(a.tool)}}</span>
      <span v-if="plan.priority" class="badge" :class="PRIO[plan.priority]">{{plan.priority}} priority</span>
      <StatusBadge :s="a.status"/><span class="spacer"></span>
      <template v-if="canDecide && a.status==='proposed'">
        <button class="btn sm" :disabled="busy" @click="$emit('decide', a, false)"><Icon name="x" :size="14"/>Reject</button>
        <button class="btn sm primary" :disabled="busy" @click="$emit('decide', a, true)"><Icon name="check" :size="14"/>Approve</button></template></div>
    <div v-if="plan.objective" class="small" style="margin-top:6px"><b>What:</b> {{plan.objective}}</div>
    <div v-if="plan.why || a.rationale" class="small" style="margin-top:3px"><b>{{a.kind==='recon' ? 'Purpose' : 'Why'}}:</b> {{plan.why || plan.purpose || a.rationale}}</div>
    <div v-if="plan.endpoint || (plan.parameters && plan.parameters.length)" class="small" style="margin-top:3px"><b>Endpoint:</b> <span class="mono break">{{plan.endpoint || plan.target}}</span>
      <span v-for="p in (plan.parameters||[])" :key="p" class="tag cool" style="margin-left:4px">{{p}}</span></div>
    <div v-if="a.expected" class="small muted" style="margin-top:3px"><b>Expected:</b> {{a.expected}}</div>
    <div class="mono small break" style="margin-top:8px"><div v-for="t in targets" :key="t">{{t}}</div>
      <a v-if="a.targets.length>4" class="small" style="cursor:pointer" @click="showAll=!showAll">{{showAll ? 'show less' : '+'+(a.targets.length-4)+' more'}}</a></div>
    <div v-if="Object.keys(a.options||{}).length" class="row wrap" style="gap:5px;margin-top:6px"><span v-for="(v,k) in a.options" :key="k" class="tag cool">{{k}}={{v}}</span></div>
    <div v-if="a.validation" class="small" :style="{color: a.status==='invalid' ? 'var(--bad)' : 'var(--warn)', marginTop:'6px'}">{{a.status==='invalid' ? 'Blocked by validation: ' : ''}}{{a.validation}}</div>
    <div v-if="a.result && a.result.step_status" class="small" style="margin-top:8px;padding-top:8px;border-top:1px dashed var(--line2)">
      <div class="row wrap" style="gap:8px"><span class="muted">Result:</span><b>{{res.seen || 0}} records</b><span class="muted">({{res.new || 0}} new)</span>
        <span v-if="findings" class="badge warn">{{findings}} finding{{findings>1?'s':''}}</span>
        <span v-if="res.error" style="color:var(--warn)">{{res.error}}</span><span class="spacer"></span>
        <a v-if="res.records && res.records.length" style="cursor:pointer" @click="showRecs=!showRecs">{{showRecs ? 'hide' : 'show'}} records</a></div>
      <div v-if="showRecs" class="recs"><div v-for="(r,i) in res.records" :key="i" class="mono">
        <template v-if="r.kind==='finding'"><span class="badge" :class="SEV_BADGE[r.data && r.data.severity]">{{r.data && r.data.severity}}</span> <b>{{r.title}}</b> {{r.data && r.data.url}}
          <span v-if="r.data && r.data.evidence" class="faint"> · {{String(r.data.evidence).slice(0,200)}}</span></template>
        <template v-else><span v-if="r.status" class="status" :class="fmt.sclass(r.status)">{{r.status}}</span> {{r.value}}
          <span v-if="r.title" class="faint"> {{r.title}}</span>
          <span v-for="t in (r.tags||[])" :key="t" class="tag" :class="tagClass(t)">{{t}}</span></template></div></div></div>
  </div>`,
};
const AgentPanel = {
  components: { ActionCard, ResultsExplorer },
  props: { scanId: Number, view: { type: String, default: 'analysis' } },
  emits: ['switch'],
  setup(props) {
    const st = ref(null), msg = ref(''), busy = ref(false), showModelReasoning = ref({});
    let timer;
    const load = async () => { st.value = await guard(() => api('GET', `/api/scans/${props.scanId}/agent`)); };
    onMounted(load);
    watch(() => store.agentTick[props.scanId], () => { clearTimeout(timer); timer = setTimeout(load, 250); });
    const run = computed(() => st.value && st.value.run);
    const live = computed(() => run.value && ['thinking', 'executing', 'awaiting_approval'].includes(run.value.status));
    const stream = computed(() => store.agentStream[props.scanId]);
    const scan = computed(() => store.scans[props.scanId]);
    const reconDone = computed(() => scan.value && !LIVE_SCAN.includes(scan.value.status));
    const mine = (a) => (props.view === 'testing') === (a.kind !== 'recon');
    const actions = computed(() => (st.value && st.value.actions) || []);
    const pending = computed(() => actions.value.filter((a) => a.status === 'proposed' && mine(a)));
    const pendingOther = computed(() => actions.value.filter((a) => a.status === 'proposed' && !mine(a)).length);
    const tests = computed(() => actions.value.filter((a) => a.kind !== 'recon'));
    const turns = computed(() => {
      if (!st.value) return [];
      const m = {};
      const get = (n) => m[n] || (m[n] = { n, events: [], actions: [] });
      st.value.events.filter((e) => e.kind !== 'decision' && e.kind !== 'results').forEach((e) => get(e.turn || 0).events.push(e));
      actions.value.forEach((a) => get(a.turn).actions.push(a));
      return Object.values(m).sort((a, b) => b.n - a.n).map((t) => {
        const an = (t.events.find((e) => e.kind === 'analysis') || {}).data;
        return { ...t, analysis: an, stage: an ? an.stage : 'analysis', other: t.events.filter((e) => e.kind !== 'analysis') };
      }).filter((t) => props.view === 'testing' ? ['testing', 'done'].includes(t.stage) : t.stage !== 'testing');
    });
    const act = async (path, body, ok) => {
      busy.value = true;
      const r = await guard(() => api('POST', `/api/scans/${props.scanId}/agent/${path}`, body), ok);
      busy.value = false; load(); return r;
    };
    const start = () => act('start', undefined, 'AI analysis started');
    const stop = () => confirm('Stop the AI? Running actions are cancelled; results so far are kept.') && act('stop', undefined, 'Stopped');
    const send = async () => { const t = msg.value.trim(); if (!t) return; const r = await act('message', { text: t }, live.value ? 'Noted — the AI will read it next turn' : 'Sent — the AI is resuming'); if (r) msg.value = ''; };
    const decide = (a, approve) => act('actions/' + a.id, { approve }, approve ? `#${a.id} approved` : `#${a.id} rejected`);
    const decideAll = (approve) => confirm(approve ? `Approve all ${pending.value.length} proposed items?` : 'Reject all proposed items?') && act('decide-all', { approve });
    const STAGE = { recon: 'AI Recon', analysis: 'Analysis', testing: 'Testing', done: 'Done' };
    return { st, run, live, stream, pending, pendingOther, tests, turns, msg, busy, start, stop, send, decide, decideAll, md, fmt, SEV, AGENT_TEXT, reconDone, showModelReasoning, STAGE, PRIO };
  },
  template: `<div class="stack" v-if="st">
    <div class="card card-body">
      <div class="row wrap"><Icon :name="view==='testing' ? 'zap' : 'bot'"/><h2>{{view==='testing' ? 'Testing · AI-planned tests' : 'Analysis · the AI brain'}}</h2>
        <StatusBadge v-if="run" :s="run.status"/><span v-if="run" class="badge" :class="st.mode==='testing' ? 'accent' : st.mode==='recon' ? 'warm' : 'info'">stage: {{STAGE[st.mode]}}</span>
        <span class="spacer"></span><span v-if="run" class="small muted">turn {{run.turn}}/{{run.max_turns}} · {{run.model || st.model}}</span></div>
      <div v-if="view==='analysis'" class="small muted" style="margin-top:6px">The AI correlates everything collected, lists what it still doesn't know and requests more <b>Recon</b> on specific in-scope targets when it needs it, repeating until the attack surface is understood. Then it moves to <b>Testing</b>. Every request is checked by the server and needs your approval.</div>
      <div v-else class="small muted" style="margin-top:6px">When the analysis is sufficient the AI writes a test plan using only the five testing tools (sqlmap, Dalfox, CRLFuzz, FFuf, Nuclei). For each test it explains what and why, names the target, endpoint and parameters, and sets the tool options. Results go back to the AI, which plans more tests, returns to Analysis, or finishes.</div>
      <div v-if="!st.configured" class="banner" style="margin:12px 0 0"><Icon name="key"/><div style="flex:1">AI provider not configured. Add your OpenRouter API key and model first.</div><a class="btn sm primary" href="#/settings">Settings</a></div>
      <div v-if="run && run.error && !live" class="small" style="color:var(--bad);margin-top:10px">{{run.error}}</div>
      <div class="row wrap" style="margin-top:12px">
        <button v-if="!run || ['done','failed','stopped'].includes(run.status)" class="btn primary" :disabled="busy || !st.configured || !reconDone" @click="start">
          <Icon name="sparkles"/>{{run ? 'Start a new AI session' : 'Start AI analysis'}}</button>
        <span v-if="!reconDone" class="small muted">Available when recon finishes.</span>
        <button v-if="live" class="btn danger" :disabled="busy" @click="stop"><Icon name="stop"/>Stop AI</button>
        <span v-if="st.auto_approve_recon" class="badge warn">auto-approve recon ON</span><span v-if="st.auto_approve" class="badge warn">auto-approve tests ON</span>
      </div>
      <div v-if="run" class="row" style="margin-top:12px;gap:8px">
        <input v-model="msg" @keydown.enter="send" :placeholder="live ? 'Guide the AI (read on its next turn)…' : 'Ask the AI to continue, e.g. focus on the API hosts…'" maxlength="4000">
        <button class="btn" :disabled="busy || !msg.trim()" @click="send"><Icon name="send" :size="15"/>{{live ? 'Note' : 'Continue'}}</button></div>
    </div>

    <div v-if="run && run.status==='thinking'" class="card card-body">
      <div class="row"><Icon name="loader" spin/><b>{{AGENT_TEXT.thinking}}</b><span class="spacer"></span><span class="small muted" v-if="stream">{{fmt.n(stream.chars)}} chars</span></div>
      <div v-if="stream && stream.reasoning_tail" class="thought">{{stream.reasoning_tail}}</div>
      <div v-if="stream && stream.tail" class="console" style="max-height:160px;margin-top:8px">{{stream.tail}}</div>
    </div>
    <div v-if="run && run.status==='executing'" class="card card-body row"><Icon name="loader" spin/><b>{{AGENT_TEXT.executing}}</b>
      <span class="small muted">Progress and output are in the Steps panel above.</span></div>

    <div v-if="pendingOther" class="banner" style="cursor:pointer" @click="$emit('switch', view==='testing' ? 'analysis' : 'testing')"><Icon name="bot"/>
      <div style="flex:1">{{pendingOther}} item(s) waiting for approval in <b>{{view==='testing' ? 'Analysis (recon requests)' : 'Testing (test plan)'}}</b>.</div><span class="btn sm primary">Open</span></div>
    <div v-if="pending.length && run && run.status==='awaiting_approval'" class="card approval">
      <div class="card-head"><div><h2>{{pending.length}} {{view==='testing' ? 'planned test' : 'recon request'}}{{pending.length>1?'s':''}} to approve</h2><div class="small muted">Already checked against scope and the tool schema.</div></div>
        <div class="row" style="gap:6px"><button class="btn sm" :disabled="busy" @click="decideAll(false)">Reject all</button><button class="btn sm primary" :disabled="busy" @click="decideAll(true)">Approve all</button></div></div>
      <div class="card-body stack"><ActionCard v-for="a in pending" :key="a.id" :a="a" can-decide :busy="busy" @decide="decide"/></div>
    </div>

    <div v-if="view==='testing' && tests.length" class="card">
      <div class="card-head"><h2>Test plan</h2><span class="small muted">{{tests.filter(t=>['completed','failed','skipped'].includes(t.status)).length}} of {{tests.length}} executed</span></div>
      <div class="table-wrap"><table><thead><tr><th>#</th><th>Priority</th><th>Test</th><th>Tool</th><th>Endpoint / params</th><th>Status</th><th>Result</th></tr></thead>
        <tbody><tr v-for="a in tests" :key="a.id"><td class="small muted">{{a.id}}</td>
          <td><span class="badge" :class="PRIO[a.plan && a.plan.priority]">{{(a.plan && a.plan.priority) || '—'}}</span></td>
          <td style="min-width:200px"><b>{{(a.plan && a.plan.title) || a.tool}}</b><div class="small muted">{{a.plan && a.plan.objective}}</div></td>
          <td class="small">{{a.tool}}</td>
          <td class="small mono break" style="max-width:280px">{{(a.plan && (a.plan.endpoint || a.plan.target)) || a.targets[0]}}<div><span v-for="p in ((a.plan && a.plan.parameters) || [])" :key="p" class="tag cool">{{p}}</span></div></td>
          <td><StatusBadge :s="a.status"/></td>
          <td class="small">{{a.result && a.result.step_status ? (a.result.seen || 0) + ' records' : ''}}
            <span v-if="a.result && a.result.records && a.result.records.filter(r=>r.kind==='finding').length" class="badge warn">{{a.result.records.filter(r=>r.kind==='finding').length}} findings</span></td></tr></tbody></table></div>
    </div>

    <div v-if="!turns.length" class="card"><Empty :icon="view==='testing' ? 'zap' : 'bot'" :title="view==='testing' ? 'No test plan yet' : 'No AI activity yet'"
      :text="view==='testing' ? 'The AI moves to Testing once its analysis is sufficient.' : (reconDone ? 'Start the AI analysis.' : 'Analysis starts after recon completes.')"/></div>
    <div v-for="t in turns" :key="t.n" class="card">
      <div class="card-head"><h2>{{t.n ? 'Turn ' + t.n : 'Session'}}</h2><span v-if="t.analysis" class="badge" :class="t.stage==='testing' ? 'accent' : t.stage==='done' ? 'ok' : 'info'">{{STAGE[t.stage]}}</span>
        <span class="spacer"></span><span v-if="t.analysis && t.analysis.tier" class="badge" :class="t.analysis.tier==='pro'?'warn':''" :title="t.analysis.route_reason||''">{{t.analysis.tier==='pro'?'Pro':'Flash'}}</span><span v-if="t.analysis && t.analysis.cache_hit" class="badge ok" title="Identical request answered from cache — no cost">cached</span><span class="small muted" v-if="t.analysis && t.analysis.model">{{t.analysis.model}}<span v-if="t.analysis.cost != null"> · \${{Number(t.analysis.cost).toFixed(4)}}</span></span></div>
      <div class="card-body stack">
        <template v-for="e in t.other" :key="e.id">
          <div v-if="e.kind==='stage'" class="stage-change"><Icon name="chev" :size="14"/><b>{{STAGE[e.data.from]}} → {{STAGE[e.data.to]}}</b><span class="small"> {{e.data.text.replace(/^AI moved from \\w+ to \\w+\\.\\s*/, '')}}</span></div>
          <div v-else-if="e.kind==='phase'" class="small row"><Icon name="radar" :size="14"/><span class="muted">{{e.data.text}}</span><span class="spacer"></span><span class="faint">{{fmt.ago(e.created)}}</span></div>
          <div v-else-if="e.kind==='user_note'" class="note-bubble"><b>You:</b> {{e.data.text}}</div>
          <div v-else-if="e.kind==='skills'" class="small muted">Skills loaded: <span v-for="k in e.data.used" :key="k.id" class="tag" :class="k.category==='testing' ? 'warm' : 'cool'" :title="(k.category||'') + ' skill'">{{k.name}}</span></div>
          <div v-else-if="e.kind==='error'" class="small" style="color:var(--bad)">{{e.data.text}}<pre v-if="e.data.raw" class="console" style="max-height:140px">{{e.data.raw}}</pre></div>
          <div v-else-if="e.kind==='budget'" class="banner" style="margin:0"><Icon name="bounty"/><div style="flex:1"><b>AI budget reached — scan paused, not finished.</b><div class="small">{{e.data.text}}</div>
            <div v-if="e.data.unfinished && e.data.unfinished.length" class="small" style="margin-top:6px"><b>Still unfinished:</b><ul style="margin:4px 0 0 18px"><li v-for="u in e.data.unfinished" :key="u">{{u}}</li></ul></div></div></div>
          <div v-else-if="e.kind==='escalation' || e.kind==='routing'" class="small"><span class="badge warn">Pro</span> {{e.data.text}}<div v-if="e.data.question" class="muted">Question: {{e.data.question}}</div></div>
          <div v-else class="small muted">{{e.data.text}}</div>
        </template>
        <template v-if="t.analysis">
          <div class="md" v-html="md(t.analysis.summary)"></div>
          <div v-if="t.analysis.reasoning" class="reasoning"><b>Why this stage and these steps</b><div>{{t.analysis.reasoning}}</div></div>
          <div v-if="t.analysis.readiness" class="small"><b>Ready to test?</b> {{t.analysis.readiness}}</div>
          <div v-if="t.analysis.model_reasoning" class="small"><a style="cursor:pointer" @click="showModelReasoning[t.n]=!showModelReasoning[t.n]">{{showModelReasoning[t.n] ? 'Hide' : 'Show'}} the model's reasoning trace</a>
            <div v-if="showModelReasoning[t.n]" class="thought">{{t.analysis.model_reasoning}}</div></div>
          <div v-if="t.analysis.attack_surface && t.analysis.attack_surface.length"><div class="cat">Attack surface</div>
            <div v-for="(x,i) in t.analysis.attack_surface" :key="i" class="finding"><div class="row wrap" style="gap:6px"><span class="mono small break"><b>{{x.asset}}</b></span><span v-if="x.type" class="badge">{{x.type}}</span>
              <span v-for="tch in (x.technologies||[])" :key="tch" class="tag cool">{{tch}}</span></div><div v-if="x.notes" class="small muted">{{x.notes}}</div></div></div>
          <div v-if="t.analysis.information_gaps && t.analysis.information_gaps.length"><div class="cat">Information gaps</div>
            <ul class="small" style="margin:0;padding-left:20px"><li v-for="(g,i) in t.analysis.information_gaps" :key="i">{{g}}</li></ul></div>
          <div v-if="t.analysis.findings && t.analysis.findings.length"><div class="cat">Findings &amp; leads</div>
            <div v-for="(f,i) in t.analysis.findings" :key="i" class="finding"><div class="row wrap" style="gap:6px"><span class="badge" :class="SEV[f.severity]">{{f.severity || 'info'}}</span><b>{{f.title}}</b><span v-if="f.confidence" class="small faint">{{f.confidence}} confidence</span></div>
              <div v-if="f.target" class="mono small break muted">{{f.target}}</div><div v-if="f.evidence" class="small">{{f.evidence}}</div></div></div>
          <div v-if="t.analysis.endpoints && t.analysis.endpoints.length"><div class="cat">Endpoints &amp; parameters</div>
            <div v-for="(e,i) in t.analysis.endpoints" :key="i" class="small" style="margin:4px 0"><span class="badge">{{e.method || 'GET'}}</span> <span class="mono break">{{e.url}}</span>
              <span v-for="p in (e.parameters||[])" :key="p" class="tag cool" style="margin-left:4px">{{p}}</span><span v-if="e.why" class="muted"> — {{e.why}}</span></div></div>
          <div v-if="t.analysis.manual_checks && t.analysis.manual_checks.length"><div class="cat">Manual checks</div>
            <ul class="small" style="margin:0;padding-left:20px"><li v-for="(m,i) in t.analysis.manual_checks" :key="i">{{m}}</li></ul></div>
        </template>
        <div v-if="t.actions.length"><div class="cat">{{t.stage==='testing' ? 'Planned tests' : 'Recon requests'}}</div><div class="stack"><ActionCard v-for="a in t.actions" :key="a.id" :a="a" :can-decide="run && run.status==='awaiting_approval'" :busy="busy" @decide="decide"/></div></div>
      </div>
    </div>
    <div v-if="view==='testing'"><div class="cat" style="margin:6px 0 8px">Findings from testing tools</div>
      <ResultsExplorer :scan-id="scanId" :program="null" initial-kind="finding" :initial-tags="['via-testing']"/></div>
  </div>
  <div v-else class="progress indet"><div></div></div>`,
};

// ------------------------------------------------------------------ program detail
const AiStartModal = {
  props: { program: String, programName: String, targets: Array },
  emits: ['close'],
  setup(props) {
    const plan = ref(null), busy = ref(false), ack = ref(false);
    onMounted(async () => { plan.value = await guard(() => api('GET', '/api/ai-scan/plan' + (props.program ? '?program=' + encodeURIComponent(props.program) : ''))); });
    const start = async () => {
      busy.value = true;
      const r = await guard(() => api('POST', '/api/scans/ai', { program: props.program || null, targets: props.targets }));
      busy.value = false;
      if (r) { toast('AI recon started', 'ok'); go('/scans/' + r.id); }
    };
    return { plan, busy, ack, start };
  },
  template: `<div class="modal-bg" @click.self="$emit('close')"><div class="modal card" style="max-width:560px">
    <div class="card-head"><h2><Icon name="bot"/> AI mode</h2><button class="btn ghost icon sm" @click="$emit('close')"><Icon name="x"/></button></div>
    <div v-if="!plan" class="progress indet"><div></div></div>
    <div v-else class="card-body stack">
      <div class="small muted">The AI reads the program policy and your selected scope, picks the recon strategy, tools and skills itself, keeps exploring until nothing useful is left, then moves to Analysis. Recon steps run without asking you. Only public, unauthenticated pages are touched.</div>
      <div><div class="small faint">Program</div><b>{{programName || 'ad-hoc'}}</b></div>
      <div><div class="small faint">Selected scope ({{targets.length}})</div>
        <div class="row wrap" style="gap:6px;margin-top:4px"><span v-for="t in targets.slice(0,12)" :key="t" class="tag mono">{{t}}</span><span v-if="targets.length>12" class="faint small">+{{targets.length-12}}</span></div></div>
      <div><div class="small faint">Taken from the policy</div>
        <ul class="small" style="margin:4px 0 0 18px;padding:0"><li v-for="n in plan.notes" :key="n">{{n}}</li><li v-if="!plan.has_policy">No policy text stored for this program.</li></ul></div>
      <div v-if="plan.no_automation" class="banner" style="margin:0"><Icon name="shield"/>
        <div class="small">The policy seems to restrict automated scanning. Read it before starting.
          <label class="check" style="margin-top:6px"><input type="checkbox" v-model="ack"><span>I checked the policy — automated recon is allowed for this scope</span></label></div></div>
      <div v-if="!plan.ai_configured" class="small" style="color:var(--warn)">AI is not configured — <a href="#/settings">add your OpenRouter key</a> first.</div>
      <button class="btn primary block" style="height:44px" :disabled="busy || !plan.ai_configured || !targets.length || (plan.no_automation && !ack)" @click="start">
        <Icon :name="busy?'loader':'play'" :spin="busy"/>Start AI</button>
      <div class="small faint center">Flash {{plan.models.flash}} by default · Pro {{plan.models.pro}} only when needed · {{plan.cost_mode==='economical'?'Economical':'Automatic'}} mode<span v-if="plan.scan_budget"> · AI budget \${{plan.scan_budget}}</span></div>
    </div></div></div>`,
};

const ProgramView = {
  components: { ResultsExplorer, AIPanel, CustomProgramModal, AiStartModal },
  setup() {
    const aiOpen = ref(false);
    const p = ref(null), tab = ref('scope'), sel = ref(new Set()), syncing = ref(false), scans = ref([]), showOut = ref(false), edit = ref(false), showPolicy = ref(false);
    const handle = computed(() => store.route.params.handle);
    const load = async () => {
      p.value = await guard(() => api('GET', '/api/programs/' + encodeURIComponent(handle.value)));
      if (p.value && !p.value.scopes_synced && !p.value.is_custom) await syncScopes();
      scans.value = await guard(() => api('GET', '/api/scans?program=' + encodeURIComponent(handle.value))) || [];
      scans.value.forEach((s) => { store.scans[s.id] = s; });
    };
    const syncScopes = async () => {
      syncing.value = true;
      const r = await guard(() => api('POST', `/api/programs/${encodeURIComponent(handle.value)}/sync-scopes`));
      syncing.value = false;
      if (r) { p.value = await api('GET', '/api/programs/' + encodeURIComponent(handle.value)); toast(`Loaded ${r.count} scope entries`, 'ok'); }
    };
    onMounted(load);
    const inScope = computed(() => (p.value?.scopes || []).filter((s) => s.in_scope));
    const outScope = computed(() => (p.value?.scopes || []).filter((s) => !s.in_scope));
    const scannable = computed(() => inScope.value.filter((s) => s.target));
    const toggle = (id) => { const s = new Set(sel.value); s.has(id) ? s.delete(id) : s.add(id); sel.value = s; };
    const selectAll = () => { sel.value = sel.value.size === scannable.value.length ? new Set() : new Set(scannable.value.map((s) => s.id)); };
    const selTargets = computed(() => inScope.value.filter((s) => sel.value.has(s.id)).map((s) => s.identifier));
    const startScan = () => { store.draft = { program: handle.value, targets: selTargets.value }; go('/new'); };
    const policy = computed(() => md(p.value?.data?.policy || ''));
    const saved = () => { edit.value = false; load(); };
    const liveScans = computed(() => scans.value.map((s) => store.scans[s.id] || s));
    return { p, tab, sel, syncing, syncScopes, inScope, outScope, scannable, toggle, selectAll, startScan, liveScans, fmt, showOut, policy, showPolicy, edit, saved, handle, aiOpen, selTargets };
  },
  template: `<div class="page" v-if="p">
    <div class="crumbs"><a href="#/programs">Programs</a> / {{p.handle}}</div>
    <div class="page-head">
      <div class="row" style="min-width:0"><img v-if="p.data.profile_picture" :src="p.data.profile_picture" referrerpolicy="no-referrer" style="width:46px;height:46px;border-radius:12px" alt="">
        <div style="min-width:0"><h1 class="ellipsis">{{p.name}}</h1>
          <div class="row wrap small" style="gap:6px;margin-top:4px">
            <span v-if="p.data.offers_bounties" class="badge ok">bounty</span><span v-if="p.is_custom" class="badge">custom</span>
            <span v-if="p.data.submission_state" class="badge" :class="p.data.submission_state==='open'?'':'warn'">{{p.data.submission_state}}</span>
            <span v-if="p.launched" class="muted">{{p.is_custom ? 'Created' : 'Launched'}} {{fmt.date(p.launched)}}</span>
            <a v-if="!p.is_custom" :href="'https://hackerone.com/'+p.handle" target="_blank" rel="noopener noreferrer" class="small">hackerone.com/{{p.handle}} <Icon name="ext" :size="12"/></a></div></div></div>
      <div class="row"><button v-if="!p.is_custom" class="btn" @click="syncScopes" :disabled="syncing"><Icon name="refresh" :spin="syncing"/>Refresh scope</button>
        <button v-else class="btn" @click="edit=true">Edit scope</button></div>
    </div>
    <div class="grid g4" style="margin-bottom:18px">
      <div class="card stat"><div class="k">In-scope assets</div><div class="v">{{inScope.length}}</div></div>
      <div class="card stat"><div class="k">Live hosts</div><div class="v">{{fmt.n(p.counts.live)}}</div></div>
      <div class="card stat"><div class="k">Subdomains</div><div class="v">{{fmt.n(p.counts.subdomain)}}</div></div>
      <div class="card stat"><div class="k">URLs</div><div class="v">{{fmt.n(p.counts.url)}}</div></div>
    </div>
    <div class="tabs"><button v-for="t in [['scope','Scope'],['scans','Scans'],['results','Results'],['ai','AI analysis']]" :key="t[0]" :class="{on:tab===t[0]}" @click="tab=t[0]">{{t[1]}}
      <span v-if="t[0]==='scans' && liveScans.length" class="badge">{{liveScans.length}}</span></button></div>

    <template v-if="tab==='scope'">
      <div class="card">
        <div class="card-head"><div><h2>In scope</h2><div class="small muted">Select the assets you want to investigate.</div></div>
          <button class="btn sm" @click="selectAll" v-if="scannable.length">{{sel.size===scannable.length ? 'Clear' : 'Select all scannable'}}</button></div>
        <div v-if="!inScope.length"><Empty icon="target" title="No scope loaded" text="Refresh scope from HackerOne."/></div>
        <div v-for="s in inScope" :key="s.id" class="scope-row" :class="{off:!s.target}">
          <input type="checkbox" :disabled="!s.target" :checked="sel.has(s.id)" @change="toggle(s.id)" style="margin-top:3px">
          <div style="min-width:0;flex:1" @click="s.target && toggle(s.id)" :style="{cursor: s.target?'pointer':'default'}">
            <div class="mono break" style="font-size:13.5px;font-weight:600">{{s.identifier}}</div>
            <div class="row wrap small" style="gap:6px;margin-top:4px"><span class="badge">{{s.asset_type}}</span>
              <span v-if="s.bounty" class="badge ok">bounty</span><span v-else class="badge">no bounty</span>
              <span v-if="s.max_severity" class="badge" :class="{critical:'bad',high:'warn'}[s.max_severity]">max {{s.max_severity}}</span>
              <span v-if="!s.target" class="faint">not scannable by web tools</span></div>
            <div v-if="s.instruction" class="small muted" style="margin-top:6px;white-space:pre-wrap">{{s.instruction.slice(0,400)}}</div></div></div>
      </div>
      <div class="card" style="margin-top:16px" v-if="outScope.length">
        <div class="card-head" style="cursor:pointer" @click="showOut=!showOut"><div><h2>Out of scope <span class="badge bad">{{outScope.length}}</span></h2>
          <div class="small muted">Automatically excluded from every active tool.</div></div><Icon :name="showOut?'chevd':'chev'"/></div>
        <div v-if="showOut"><div v-for="s in outScope" :key="s.id" class="scope-row"><Icon name="shield" :size="16" style="color:var(--bad);margin-top:2px"/>
          <div style="min-width:0"><div class="mono break">{{s.identifier}}</div><div class="small muted">{{s.asset_type}}<span v-if="s.instruction"> · {{s.instruction.slice(0,200)}}</span></div></div></div></div>
      </div>
      <div class="card" style="margin-top:16px" v-if="p.data.policy">
        <div class="card-head" style="cursor:pointer" @click="showPolicy=!showPolicy"><h2>Program policy</h2><Icon :name="showPolicy?'chevd':'chev'"/></div>
        <div v-if="showPolicy" class="card-body md" v-html="policy"></div></div>
      <div class="sticky-bar row"><span class="muted">{{sel.size}} selected</span><span class="spacer"></span>
        <button class="btn" :disabled="!sel.size" @click="startScan" title="Choose and configure the recon tools yourself"><Icon name="settings"/>Manual</button>
        <button class="btn primary" :disabled="!sel.size" @click="aiOpen=true" title="The AI does everything: strategy, tools, skills, recon, then analysis"><Icon name="bot"/>AI</button></div>
    </template>

    <div v-if="tab==='scans'" class="card">
      <div v-if="!liveScans.length"><Empty title="No scans for this program" text="Select scope entries and configure a scan."/></div>
      <a v-for="s in liveScans" :key="s.id" class="list-item" :href="'#/scans/'+s.id">
        <div style="min-width:0;flex:1"><div class="ellipsis" style="font-weight:600">#{{s.id}} · {{s.name}}</div>
          <div class="small muted">{{fmt.ago(s.created)}} <span v-if="s.started">· {{fmt.dur(s.started, s.finished)}}</span> ·
            <span v-for="(n,k) in (s.counts||{})" :key="k" v-show="k!=='param'">{{fmt.n(n)}} {{k}} </span></div></div>
        <StatusBadge :s="s.status"/></a>
    </div>
    <ResultsExplorer v-if="tab==='results'" :program="p.handle" distinct/>
    <AIPanel v-if="tab==='ai'" :program="p.handle"/>
    <CustomProgramModal v-if="edit" :program="p" @close="edit=false" @saved="saved"/>
    <AiStartModal v-if="aiOpen" :program="p.handle" :program-name="p.name" :targets="selTargets" @close="aiOpen=false"/>
  </div>
  <div v-else class="page"><div class="progress indet"><div></div></div></div>`,
};

// ------------------------------------------------------------------ scan builder
const PRESETS = [
  { id: 'passive', name: 'Passive recon', desc: 'No traffic to the target', tools: ['subfinder', 'assetfinder', 'waybackurls', 'gau'] },
  { id: 'surface', name: 'Attack surface', desc: 'Subdomains → live hosts', tools: ['subfinder', 'assetfinder', 'httpx'] },
  { id: 'full', name: 'Full recon', desc: 'Discover, probe, crawl, archive', tools: ['subfinder', 'assetfinder', 'waybackurls', 'gau', 'httpx', 'katana', 'gospider'] },
  { id: 'deep', name: 'Deep recon', desc: 'Full recon + JS, APIs, params, CORS, takeovers', tools: ['subfinder', 'assetfinder', 'waybackurls', 'gau', 'httpx', 'subzy', 'wafw00f', 'katana', 'gospider', 'apidocs', 'graphqlcheck', 'corscheck', 'jsendpoints', 'secretfinder', 'retirejs', 'nuclei-analysis'] },
];
const ScanBuilder = {
  setup() {
    const draft = store.draft || {};
    const program = ref(draft.program || store.route.query.program || null);
    const scopes = ref([]), programs = ref([]);
    const targetText = ref((draft.targets || []).join('\n'));
    const exclusions = ref('');
    const name = ref('');
    const selected = ref({});
    const options = reactive({});
    const expanded = ref(null);
    const settings = reactive({ rate_limit: 50, threads: 10, step_timeout: 60, headers: '', strict_scope: true, filter_static: true });
    const aiAuto = ref(true), aiReady = ref(false), reconMode = ref('manual');
    const busy = ref(false);
    store.draft = null;
    onMounted(async () => {
      const t = await guard(() => api('GET', '/api/tools'));
      if (t) { store.tools = t.tools; store.wordlists = t.wordlists; t.tools.forEach((tool) => { const o = {}; tool.options.forEach((x) => { o[x.key] = x.default; }); options[tool.id] = o; }); }
      const st = await guard(() => api('GET', '/api/settings'));
      if (st) { settings.rate_limit = st.default_rate_limit; settings.threads = st.default_threads; settings.headers = (st.default_headers || []).join('\n'); aiAuto.value = st.ai_auto_default; aiReady.value = st.ai_configured; }
      programs.value = await guard(() => api('GET', '/api/programs')) || [];
      if (program.value) loadScope();
      if (!Object.keys(selected.value).length) applyPreset(PRESETS[2]);
    });
    const loadScope = async () => {
      if (!program.value) { scopes.value = []; return; }
      const p = await guard(() => api('GET', '/api/programs/' + encodeURIComponent(program.value)));
      scopes.value = p ? p.scopes : [];
    };
    watch(program, loadScope);
    const applyPreset = (p) => { const s = {}; p.tools.forEach((t) => { s[t] = true; }); selected.value = s; };
    const toggleTool = (id) => { selected.value = { ...selected.value, [id]: !selected.value[id] }; };
    const targets = computed(() => [...new Set(targetText.value.split(/[\n,]+/).map((x) => x.trim()).filter(Boolean))]);
    const scopeTargets = computed(() => scopes.value.filter((s) => s.in_scope && s.target));
    const outScope = computed(() => scopes.value.filter((s) => !s.in_scope));
    const hasTarget = (id) => targets.value.includes(id);
    const toggleTarget = (id) => {
      const t = targets.value; targetText.value = (hasTarget(id) ? t.filter((x) => x !== id) : [...t, id]).join('\n');
    };
    const chosen = computed(() => store.tools.filter((t) => selected.value[t.id] && t.phase === 'recon').sort((a, b) => a.stage - b.stage));
    const categories = computed(() => {
      const c = {};
      store.tools.filter((t) => t.phase === 'recon').forEach((t) => { (c[t.category] = c[t.category] || []).push(t); });
      return c;
    });
    const stages = computed(() => {
      const g = {}; chosen.value.forEach((t) => { const n = STAGE_OF[t.consumes] || 3; (g[n] = g[n] || []).push(t); });
      return Object.keys(g).sort().map((n) => ({ n, name: STAGE_NAME[n], tools: g[n], parallel: g[n].filter((t) => !t.active).length > 1 }));
    });
    const activeCount = computed(() => chosen.value.filter((t) => t.active).length);
    const wlGroups = computed(() => { const g = {}; store.wordlists.forEach((w) => { (g[w.group] = g[w.group] || []).push(w); }); return g; });
    const hasWildcard = computed(() => targets.value.some((t) => t.includes('*')));
    const warnings = computed(() => {
      const w = [];
      const needsRoots = chosen.value.some((t) => t.consumes === 'roots');
      if (needsRoots && !hasWildcard.value && chosen.value.some((t) => t.produces === 'subdomain') && settings.strict_scope)
        w.push('Subdomain tools find subdomains, but none of your targets is a wildcard (*.domain). With strict scope on, discovered subdomains won’t be probed.');
      if (chosen.value.some((t) => ['live', 'js'].includes(t.consumes)) && !selected.value.httpx && targets.value.every((t) => !/^https?:/.test(t)))
        w.push('Without HTTPX, later stages use https://<host> for each host. Add HTTPX to work only on confirmed live services.');
      return w;
    });
    const start = async () => {
      busy.value = true;
      const tools = {}; chosen.value.forEach((t) => { tools[t.id] = options[t.id] || {}; });
      const body = {
        program: program.value || null, name: name.value || null, targets: targets.value,
        exclusions: exclusions.value.split('\n').map((x) => x.trim()).filter(Boolean), tools,
        settings: { ...settings, headers: settings.headers.split('\n').map((x) => x.trim()).filter(Boolean) },
        ai_auto: aiAuto.value, recon_mode: reconMode.value,
      };
      const r = await guard(() => api('POST', '/api/scans', body));
      busy.value = false;
      if (r) { toast('Scan started', 'ok'); go('/scans/' + r.id); }
    };
    return { program, programs, scopes, targetText, exclusions, name, selected, options, expanded, settings, busy, PRESETS, applyPreset, toggleTool,
      targets, scopeTargets, outScope, hasTarget, toggleTarget, chosen, categories, activeCount, wlGroups, warnings, start, store, stages, aiAuto, aiReady, reconMode };
  },
  template: `<div class="page">
    <div class="crumbs"><a href="#/programs">Programs</a> / Manual scan</div>
    <div class="page-head"><div><h1>Manual scan</h1><div class="sub">You choose and configure the recon tools. For a fully automatic run, go back to the program, select scope and press <b>AI</b>.</div></div></div>
    <div class="cols">
      <div class="stack">
        <div class="card"><div class="card-head"><h2>1 · Targets</h2><span class="badge accent">{{targets.length}}</span></div>
          <div class="card-body stack">
            <label class="field"><span>Program</span><select v-model="program"><option :value="null">— none (ad-hoc) —</option>
              <option v-for="p in programs" :key="p.handle" :value="p.handle">{{p.name}}</option></select></label>
            <div v-if="scopeTargets.length"><div class="small muted" style="margin-bottom:6px">In-scope assets — tap to toggle</div>
              <div class="row wrap" style="gap:6px"><span v-for="s in scopeTargets" :key="s.id" class="tag" :class="{on: hasTarget(s.identifier)}" style="font-size:12px;padding:3px 9px" @click="toggleTarget(s.identifier)">
                <Icon v-if="hasTarget(s.identifier)" name="check" :size="11"/> {{s.identifier}}</span></div></div>
            <label class="field"><span>Targets (one per line)</span><textarea v-model="targetText" placeholder="*.example.com&#10;api.example.com&#10;https://app.example.com/v2"></textarea>
              <div class="hint">*.domain = enumerate subdomains · domain = that host only · URL = start from that URL</div></label>
            <label class="field"><span>Extra exclusions (one per line)</span><textarea v-model="exclusions" style="min-height:50px" placeholder="status.example.com"></textarea>
              <div class="hint" v-if="outScope.length">{{outScope.length}} out-of-scope entries from the program are excluded automatically.</div></label>
          </div></div>

        <div class="card"><div class="card-head"><h2>2 · Recon tools</h2>
          <div class="row wrap" style="gap:6px"><button v-for="p in PRESETS" :key="p.id" class="btn sm" :title="p.desc" @click="applyPreset(p)">{{p.name}}</button></div></div>
          <div class="card-body">
            <template v-for="(tools, cat) in categories" :key="cat"><div class="cat">{{cat}}</div>
              <div class="grid g2" style="gap:10px">
                <div v-for="t in tools" :key="t.id" class="tool" :class="{on: selected[t.id]}">
                  <div class="th" @click="t.available && toggleTool(t.id)">
                    <label class="switch" @click.stop><input type="checkbox" :checked="selected[t.id]" :disabled="!t.available" @change="toggleTool(t.id)"><span></span></label>
                    <div style="flex:1;min-width:0"><div class="row" style="gap:6px"><b>{{t.name}}</b>
                      <span class="badge" :class="t.active?'warn':'ok'" style="font-size:10.5px">{{t.active ? 'active' : 'passive'}}</span>
                      <span v-if="!t.available" class="badge bad">missing</span></div>
                      <div class="small muted">{{t.description}}</div></div>
                    <button v-if="t.options.length" class="btn ghost sm icon" @click.stop="expanded = expanded===t.id ? null : t.id" title="Options"><Icon name="settings" :size="15"/></button>
                  </div>
                  <div v-if="expanded===t.id && options[t.id]" class="opts">
                    <template v-for="o in t.options" :key="o.key">
                      <label v-if="o.type==='bool'" class="check" style="grid-column:1/-1"><input type="checkbox" v-model="options[t.id][o.key]"><span class="small">{{o.label}}</span></label>
                      <label v-else-if="o.type==='number'" class="field"><span>{{o.label}}</span><input type="number" v-model.number="options[t.id][o.key]" :min="o.min" :max="o.max"></label>
                      <label v-else-if="o.type==='select'" class="field" style="grid-column:1/-1"><span>{{o.label}}</span><select v-model="options[t.id][o.key]"><option v-for="c in o.choices" :key="c[0]" :value="c[0]">{{c[1]}}</option></select></label>
                      <label v-else-if="o.type==='wordlist'" class="field" style="grid-column:1/-1"><span>{{o.label}}</span><select v-model="options[t.id][o.key]">
                        <optgroup v-for="(ws, g) in wlGroups" :key="g" :label="g"><option v-for="w in ws" :key="w.path" :value="w.path">{{w.path}} ({{w.lines.toLocaleString()}})</option></optgroup></select></label>
                      <label v-else class="field" style="grid-column:1/-1"><span>{{o.label}}</span><input v-model="options[t.id][o.key]"></label>
                    </template></div>
                </div></div></template>
          </div></div>
      </div>

      <div class="stack" style="position:sticky;top:16px">
        <div class="card"><div class="card-head"><h2>3 · Settings</h2></div>
          <div class="card-body stack">
            <div class="grid g2" style="gap:10px">
              <label class="field"><span>Rate limit (req/s)</span><input type="number" min="1" v-model.number="settings.rate_limit"></label>
              <label class="field"><span>Threads</span><input type="number" min="1" max="100" v-model.number="settings.threads"></label></div>
            <label class="field"><span>Max minutes per tool</span><input type="number" min="1" v-model.number="settings.step_timeout"></label>
            <label class="field"><span>Custom headers (one per line)</span><textarea v-model="settings.headers" style="min-height:54px" placeholder="X-Bug-Bounty: yourh1username"></textarea>
              <div class="hint">Many programs require an identifying header. Sent by active tools.</div></label>
            <label class="check"><input type="checkbox" v-model="settings.strict_scope"><span class="small">Strict scope — active tools only touch in-scope hosts</span></label>
            <label class="check"><input type="checkbox" v-model="settings.filter_static"><span class="small">Drop static assets (images, fonts, css)</span></label>
          </div></div>
        <div class="card card-body">
          <div class="small muted" style="margin-bottom:8px">1 · Recon pipeline</div>
          <div v-if="!chosen.length" class="muted small">No tools selected.</div>
          <div v-for="(g,i) in stages" :key="g.n" class="stage-prev">
            <div class="small faint">{{g.name}}<span v-if="g.parallel"> · passive tools in parallel</span></div>
            <div class="pipeline"><span v-for="t in g.tools" :key="t.id" class="badge" :class="t.active?'warn':'accent'">{{t.name}}</span></div>
            <div v-if="i<stages.length-1" class="arrow center faint">↓</div></div>
          <div class="small muted" style="margin:14px 0 6px">2 · Analysis → 3 · Testing (AI)</div>
          <label class="check"><input type="checkbox" v-model="aiAuto"><span class="small">Start the AI automatically when recon finishes. It can request more recon and then plans tests; nothing runs without your approval.</span></label>
          <div v-if="aiAuto && !aiReady" class="small" style="color:var(--warn);margin-top:6px">AI is not configured yet — <a href="#/settings">add your OpenRouter key</a>, or start the AI later from the scan page.</div>
          <div v-for="w in warnings" :key="w" class="small" style="color:var(--warn);margin-top:10px">⚠ {{w}}</div>
          <label class="field" style="margin-top:14px"><span>Scan name (optional)</span><input v-model="name" placeholder="auto"></label>
          <button class="btn primary block" style="margin-top:14px;height:42px" :disabled="busy || !targets.length || !chosen.length" @click="start">
            <Icon :name="busy?'loader':'play'" :spin="busy"/>Start scan · {{chosen.length}} tools</button>
          <div class="small faint center" style="margin-top:8px" v-if="activeCount">{{activeCount}} active tool(s) will send traffic at ≤ {{settings.rate_limit}} req/s.</div>
        </div>
      </div>
    </div>
  </div>`,
};

// ------------------------------------------------------------------ scans list
const ScansView = {
  setup() {
    const list = ref(null), filter = ref('all');
    onMounted(async () => { list.value = await guard(() => api('GET', '/api/scans?limit=300')) || []; list.value.forEach((s) => { store.scans[s.id] = s; }); });
    const shown = computed(() => (list.value || []).map((s) => store.scans[s.id] || s).filter((s) => filter.value === 'all' || (filter.value === 'active' ? LIVE_SCAN.includes(s.status) : filter.value === 'approval' ? (s.agent && s.agent.pending) : s.status === filter.value)));
    return { list, filter, shown, fmt };
  },
  template: `<div class="page">
    <div class="page-head"><div><h1>Scans</h1><div class="sub">Every scan, organized by program.</div></div><a class="btn primary" href="#/new"><Icon name="plus"/>New scan</a></div>
    <div class="seg" style="margin-bottom:14px"><button v-for="f in ['all','active','approval','completed','stopped','failed']" :key="f" :class="{on:filter===f}" @click="filter=f">{{f}}</button></div>
    <div class="card"><div v-if="list===null" class="progress indet"><div></div></div>
      <div v-else-if="!shown.length"><Empty title="No scans" text="Nothing matches this filter."/></div>
      <a v-for="s in shown" :key="s.id" class="list-item" :href="'#/scans/'+s.id">
        <div style="min-width:0;flex:1"><div class="ellipsis" style="font-weight:600">#{{s.id}} · {{s.name}}</div>
          <div class="small muted ellipsis">{{s.program_name || s.program || 'ad-hoc'}} · {{fmt.ago(s.created)}}<span v-if="s.started"> · {{fmt.dur(s.started, s.finished)}}</span></div></div>
        <div class="hide-sm small muted"><span v-for="(n,k) in (s.counts||{})" :key="k" v-show="k!=='param'" style="margin-left:10px">{{fmt.n(n)}} {{k}}</span></div>
        <StatusBadge v-if="s.agent" :s="s.agent.status"/><StatusBadge :s="s.status"/></a></div>
  </div>`,
};

// ------------------------------------------------------------------ scan detail
const CVE_STATUS = {
  confirmed: ['Confirmed', 'bad'], manual_approval_required: ['Manual approval required', 'warn'],
  poc_found: ['PoC found', 'info'], validated_for_target: ['Validated for target', 'info'],
  candidate: ['Candidate', ''], inconclusive: ['Inconclusive', ''],
  not_applicable: ['Not applicable', ''], blocked_by_policy: ['Blocked by policy', ''],
  false_positive: ['False positive', ''],
};
const CvePanel = {
  props: { scanId: Number },
  setup(props) {
    const data = ref({ findings: [], candidates: 0 }), busy = ref(false), level = ref(3), open = reactive({});
    const load = async () => { const r = await api('GET', `/api/scans/${props.scanId}/cve`).catch(() => null); if (r) data.value = r; };
    const run = async () => {
      busy.value = true;
      const r = await guard(() => api('POST', `/api/scans/${props.scanId}/cve/run`, { level: level.value }), 'Investigating CVEs…').catch(() => null);
      busy.value = false; if (r) await load();
    };
    const groups = computed(() => {
      const g = { confirmed: [], manual_approval_required: [], poc_found: [], validated_for_target: [], candidate: [], inconclusive: [], not_applicable: [], blocked_by_policy: [], false_positive: [] };
      (data.value.findings || []).forEach((f) => (g[f.status] || g.candidate).push(f));
      return [
        ['Confirmed vulnerabilities', ['confirmed'], g.confirmed],
        ['Needs manual approval', ['manual_approval_required'], g.manual_approval_required],
        ['Possible — PoC / candidate', ['poc_found', 'validated_for_target', 'candidate', 'inconclusive', 'blocked_by_policy'], [...g.poc_found, ...g.validated_for_target, ...g.candidate, ...g.inconclusive, ...g.blocked_by_policy]],
        ['Not applicable / false positive', ['not_applicable', 'false_positive'], [...g.not_applicable, ...g.false_positive]],
      ].filter((x) => x[2].length);
    });
    onMounted(load);
    watch(() => props.scanId, load);
    return { data, busy, level, run, groups, open, fmt, CVE_STATUS };
  },
  template: `<div class="card">
    <div class="card-head"><div><h2>CVE Execution Engine</h2><div class="small muted">Confirms whether a detected CVE is actually exploitable on the in-scope target — not just present. Only <b>Confirmed</b> results are real vulnerabilities.</div></div>
      <div class="row">
        <select v-model.number="level" class="inp sm" title="Max validation level"><option :value="1">L1 passive</option><option :value="2">L2 non-invasive</option><option :value="3">L3 safe proof</option></select>
        <button class="btn" :disabled="busy" @click="run"><Icon name="bug" :size="15" :spin="busy"/>{{busy?'Running…':'Investigate CVEs'}}</button></div></div>
    <div class="card-body">
      <div class="small muted" style="margin-bottom:10px">{{data.candidates}} technology/version candidate(s) from recon · {{(data.findings||[]).length}} CVE row(s)</div>
      <Empty v-if="!(data.findings||[]).length" text="No CVEs investigated yet. Run the engine (it reads the versions found in recon), or let the AI call it in the Testing stage."/>
      <template v-for="grp in groups" :key="grp[0]">
        <div class="step-group">{{grp[0]}} <span class="badge">{{grp[2].length}}</span></div>
        <div class="cve-row" v-for="f in grp[2]" :key="f.id">
          <div class="row wrap" style="gap:8px">
            <span class="badge" :class="(CVE_STATUS[f.status]||[])[1]">{{(CVE_STATUS[f.status]||[f.status])[0]}}</span>
            <b class="mono">{{f.cve}}</b><span class="small">{{f.component}} {{f.version}}</span>
            <span v-if="f.cvss" class="small muted">CVSS {{f.cvss}}</span><span class="badge" v-if="f.severity">{{f.severity}}</span>
            <span class="spacer"></span><button class="btn ghost sm" @click="open[f.id]=!open[f.id]">{{open[f.id]?'Hide':'Details'}}</button>
          </div>
          <div class="small" style="margin-top:4px">{{f.conclusion}}</div>
          <div v-if="f.manual_reason" class="small" style="color:var(--warn)">Manual: {{f.manual_reason}}</div>
          <div v-if="open[f.id]" class="small mono break" style="margin-top:8px;padding:8px;background:var(--bg2,rgba(127,127,127,.08));border-radius:8px">
            <div>target: {{f.target}}</div>
            <div v-if="f.poc && f.poc.refs && f.poc.refs.length">refs: <a v-for="u in f.poc.refs" :key="u" :href="u" target="_blank" rel="noopener" style="margin-right:8px">{{u}}</a></div>
            <div v-if="f.poc">poc source: {{f.poc.source}} · verified: {{f.poc.verified}} · safe check: {{f.poc.safe_check? 'yes':'no'}}<span v-if="f.poc.conditions"> · conditions: {{f.poc.conditions}}</span></div>
            <div v-if="f.evidence && Object.keys(f.evidence).length">evidence: {{JSON.stringify(f.evidence)}}</div>
            <div class="muted">validation level reached: L{{f.level}}</div>
          </div>
        </div>
      </template>
    </div>
  </div>`,
};

const ScanView = {
  components: { ResultsExplorer, AIPanel, AgentPanel, CvePanel, ScanCostPanel },
  setup() {
    const id = computed(() => store.route.params.id);
    const tab = ref({ agent: null }[store.route.query.tab] === null ? null : (store.route.query.tab || null)), selStep = ref(null), logText = ref(''), consoleEl = ref(null), showCfg = ref(false);
    const scan = computed(() => store.scans[id.value]);
    const load = async () => {
      const s = await guard(() => api('GET', '/api/scans/' + id.value));
      if (s) { store.scans[s.id] = { ...(store.scans[s.id] || {}), ...s }; if (!tab.value) tab.value = s.agent ? (s.agent.mode === 'testing' ? 'testing' : 'analysis') : 'results'; pickStep(); }
    };
    const pickStep = () => {
      const s = scan.value; if (!s || !s.steps) return;
      const run = s.steps.find((x) => x.status === 'running');
      if (selStep.value === null || (run && s.status === 'running')) selStep.value = (run || s.steps[s.steps.length - 1] || {}).id;
      loadLog();
    };
    const loadLog = async () => {
      if (!selStep.value) return;
      const r = await api('GET', `/api/scans/${id.value}/steps/${selStep.value}/log?tail=400`, undefined, true).catch(() => null);
      logText.value = r ? await r.text() : '';
      store.logs[id.value + ':' + selStep.value] = [];
      scrollDown();
    };
    const scrollDown = () => nextTick(() => { const el = consoleEl.value; if (el) el.scrollTop = el.scrollHeight; });
    const liveLines = computed(() => store.logs[id.value + ':' + selStep.value] || []);
    watch(() => liveLines.value.length, scrollDown);
    watch(() => scan.value && scan.value.steps && scan.value.steps.map((s) => s.status).join(), (n, o) => { if (o && n !== o) pickStep(); });
    watch(id, () => { selStep.value = null; load(); });
    onMounted(load);
    const tick = ref(0); const iv = setInterval(() => tick.value++, 1000); onUnmounted(() => clearInterval(iv));
    const elapsed = computed(() => { tick.value; return scan.value ? fmt.dur(scan.value.started, scan.value.finished) : ''; });
    const stop = () => confirm('Stop this scan? Results collected so far are kept.') && guard(() => api('POST', `/api/scans/${id.value}/stop`), 'Stopping…');
    const skip = () => guard(() => api('POST', `/api/scans/${id.value}/skip`), 'Skipping running step(s)…');
    const skipOne = (st) => guard(() => api('POST', `/api/scans/${id.value}/skip?step_id=${st.id}`), 'Skipping ' + toolName(st.tool) + '…');
    const groups = computed(() => {
      const st = (scan.value && scan.value.steps) || [], out = [];
      const recon = st.filter((x) => (x.phase || 'recon') === 'recon' && !x.action_id), aiRecon = st.filter((x) => x.phase === 'ai-recon'),
        testing = st.filter((x) => x.phase === 'testing');
      const byStage = {};
      recon.forEach((x) => { const t = store.tools.find((y) => y.id === x.tool) || {}; const n = STAGE_OF[t.consumes] || 3; (byStage[n] = byStage[n] || []).push(x); });
      Object.keys(byStage).sort().forEach((n) => out.push({ key: 's' + n, label: STAGE_NAME[n], steps: byStage[n] }));
      if (aiRecon.length) out.push({ key: 'air', label: 'Recon · requested by the AI', steps: aiRecon });
      if (testing.length) out.push({ key: 'ai', label: 'Testing · AI test plan', steps: testing });
      return out;
    });
    const reconSteps = computed(() => ((scan.value && scan.value.steps) || []).filter((x) => (x.phase || 'recon') === 'recon' && !x.action_id));
    const aiReconCount = computed(() => ((scan.value && scan.value.steps) || []).filter((x) => x.phase === 'ai-recon').length);
    const reconStatus = computed(() => {
      const s = scan.value; if (!s) return '';
      if (['running', 'queued'].includes(s.status)) return s.status;
      const rs = reconSteps.value; if (rs.some((x) => x.status === 'failed') && !rs.some((x) => x.status === 'completed')) return 'failed';
      if (s.status === 'recon') return 'recon';
      return s.status === 'testing' ? 'completed' : s.status;
    });
    const agentLive = computed(() => scan.value && scan.value.agent && ['thinking', 'executing', 'awaiting_approval'].includes(scan.value.agent.status));
    const sectionStatus = (sec) => {
      const a = scan.value && scan.value.agent; if (!a) return null;
      if (a.mode === sec) return a.status;
      if (sec === 'analysis') return 'completed';
      return a.tests ? 'completed' : null;
    };
    const rerun = async () => { const r = await guard(() => api('POST', `/api/scans/${id.value}/rerun`)); if (r) go('/scans/' + r.id); };
    const del = async () => { if (!confirm('Delete this scan and all its results?')) return; const r = await guard(() => api('DELETE', '/api/scans/' + id.value)); if (r) { delete store.scans[id.value]; go('/scans'); } };
    const progress = computed(() => { const st = ['testing', 'recon'].includes(scan.value?.status) ? (scan.value?.steps || []).filter((x) => x.action_id && !['completed', 'failed', 'skipped', 'cancelled'].includes(x.status) || x.status === 'running') : (scan.value?.steps || []).filter((x) => !x.action_id); return st.length ? st.filter((x) => !['pending', 'running'].includes(x.status)).length / st.length * 100 : 0; });
    const icon = (s) => ({ completed: 'check', failed: 'x', running: 'loader', skipped: 'skip', cancelled: 'stop' }[s] || 'play');
    const toolName = (tid) => (store.tools.find((t) => t.id === tid) || {}).name || tid;
    const clone = () => { const c = scan.value.config; store.draft = { program: scan.value.program, targets: c.targets }; go('/new'); };
    const lineClass = (l) => l.startsWith('$ ') ? 'cmd' : (l.startsWith('[stderr]') || l.startsWith('[!]') || l.startsWith('[exit')) ? 'err' : '';
    return { id, scan, tab, selStep, logText, liveLines, consoleEl, loadLog, elapsed, stop, skip, rerun, del, progress, icon, fmt, toolName, showCfg, clone, lineClass, skipOne, groups, reconStatus, LIVE_SCAN, aiReconCount, sectionStatus, agentLive };
  },
  template: `<div class="page" v-if="scan && scan.steps">
    <div class="crumbs"><a href="#/scans">Scans</a> / <a v-if="scan.program" :href="'#/programs/'+encodeURIComponent(scan.program)">{{scan.program_name || scan.program}}</a><span v-else>ad-hoc</span> / #{{scan.id}}</div>
    <div class="page-head">
      <div style="min-width:0"><div class="row wrap"><h1 class="break">{{scan.name}}</h1><StatusBadge :s="scan.status"/></div>
        <div class="sub small">Created {{fmt.ago(scan.created)}}<span v-if="scan.started"> · {{elapsed}}</span><span v-if="scan.error" style="color:var(--bad)"> · {{scan.error}}</span></div></div>
      <div class="row wrap">
        <template v-if="LIVE_SCAN.includes(scan.status)">
          <button class="btn" @click="skip" v-if="scan.status!=='queued'"><Icon name="skip"/>Skip running</button>
          <button class="btn danger" @click="stop"><Icon name="stop"/>Stop</button></template>
        <template v-else><button class="btn" @click="rerun"><Icon name="refresh"/>Re-run</button><button class="btn" @click="clone">Clone & edit</button>
          <button class="btn danger icon" @click="del" title="Delete"><Icon name="trash"/></button></template>
      </div>
    </div>
    <div class="progress" :class="{indet: scan.status==='queued'}" style="margin-bottom:14px"><div :style="{width: progress+'%'}"></div></div>
    <div class="phase-strip">
      <div class="ph" :class="{on: ['running','queued','recon'].includes(scan.status), sel: tab==='results'}" @click="tab='results'"><div class="k">1 · Recon</div>
        <div class="row wrap" style="margin-top:4px"><StatusBadge :s="reconStatus"/><span class="small muted">{{scan.steps.filter(s=>(s.phase||'recon')==='recon' && !s.action_id).length}} tools<span v-if="aiReconCount"> + {{aiReconCount}} AI-requested</span></span></div></div>
      <div class="ph" :class="{on: scan.agent && scan.agent.mode==='analysis' && agentLive, sel: tab==='analysis'}" @click="tab='analysis'"><div class="k">2 · Analysis · AI brain</div>
        <div class="row wrap" style="margin-top:4px"><StatusBadge v-if="sectionStatus('analysis')" :s="sectionStatus('analysis')"/><span v-else class="small muted">{{ LIVE_SCAN.includes(scan.status) ? (scan.config.ai_auto ? 'starts after recon' : 'start it after recon') : 'not started' }}</span>
          <span v-if="scan.agent && scan.agent.pending && scan.agent.mode==='analysis'" class="badge warn">{{scan.agent.pending}} to approve</span></div></div>
      <div class="ph" :class="{on: scan.agent && scan.agent.mode==='testing' && agentLive, sel: tab==='testing'}" @click="tab='testing'"><div class="k">3 · Testing</div>
        <div class="row wrap" style="margin-top:4px"><StatusBadge v-if="sectionStatus('testing')" :s="sectionStatus('testing')"/><span v-else class="small muted">waiting for the AI's test plan</span>
          <span v-if="scan.agent && scan.agent.tests" class="small muted">{{scan.agent.tests}} tests run</span>
          <span v-if="scan.agent && scan.agent.pending && scan.agent.mode==='testing'" class="badge warn">{{scan.agent.pending}} to approve</span></div></div>
    </div>
    <div class="grid scan-grid">
      <div class="card" style="align-self:start">
        <div class="card-head"><h2>Steps</h2><button class="btn ghost sm" @click="showCfg=!showCfg">{{showCfg?'Hide':'Config'}}</button></div>
        <div v-if="showCfg" class="card-body small" style="border-bottom:1px solid var(--line)">
          <div class="muted">Targets</div><div class="mono break" style="margin-bottom:8px">{{scan.config.targets.join(', ')}}</div>
          <div class="muted">Settings</div><div class="mono break">{{scan.config.settings.rate_limit}} req/s · {{scan.config.settings.threads}} threads · strict scope {{scan.config.settings.strict_scope?'on':'off'}}<span v-if="scan.config.settings.headers.length"> · {{scan.config.settings.headers.join('; ')}}</span></div></div>
        <template v-for="g in groups" :key="g.key"><div class="step-group">{{g.label}}</div>
        <div class="step" v-for="st in g.steps" :key="st.id" :class="{sel: selStep===st.id}" @click="selStep=st.id; loadLog()">
          <div class="ic" :class="st.status"><Icon :name="icon(st.status)" :size="14" :spin="st.status==='running'"/></div>
          <div style="flex:1;min-width:0"><div class="row"><b>{{toolName(st.tool)}}</b><span v-if="st.action_id" class="small faint">action #{{st.action_id}}</span><span class="spacer"></span><span class="small" :class="st.found?'':'faint'">{{fmt.n(st.found)}} found</span>
            <button v-if="st.status==='running'" class="btn ghost sm icon" title="Skip this step" @click.stop="skipOne(st)"><Icon name="skip" :size="13"/></button></div>
            <div class="small muted ellipsis">{{st.status}}<span v-if="st.inputs"> · {{st.inputs}} inputs</span><span v-if="st.started"> · {{fmt.dur(st.started, st.finished)}}</span></div>
            <div v-if="st.error" class="small ellipsis" style="color:var(--warn)" :title="st.error">{{st.error}}</div></div></div>
        </template>
      </div>
      <div class="card" style="min-width:0;align-self:start">
        <div class="card-head" style="padding:10px 14px"><div class="row"><Icon name="terminal" :size="16"/><b>{{toolName((scan.steps.find(s=>s.id===selStep)||{}).tool)}}</b><span class="small muted">output</span></div>
          <button class="btn ghost sm icon" @click="loadLog" title="Reload log"><Icon name="refresh" :size="14"/></button></div>
        <div class="console" ref="consoleEl"><template v-for="(l,i) in logText.split('\\n')" :key="'a'+i"><span :class="lineClass(l)">{{l}}</span>{{'\\n'}}</template><template v-for="(l,i) in liveLines" :key="'b'+i"><span :class="lineClass(l)">{{l}}</span>{{'\\n'}}</template><span v-if="!logText && !liveLines.length" class="err">No output yet.</span></div>
      </div>
    </div>
    <div class="tabs" style="margin-top:22px"><button :class="{on:tab==='results'}" @click="tab='results'"><Icon name="db" :size="15"/>Recon results</button>
      <button :class="{on:tab==='analysis'}" @click="tab='analysis'"><Icon name="bot" :size="15"/>Analysis<span v-if="scan.agent && scan.agent.pending && scan.agent.mode==='analysis'" class="badge warn" style="margin-left:6px">{{scan.agent.pending}}</span></button>
      <button :class="{on:tab==='testing'}" @click="tab='testing'"><Icon name="zap" :size="15"/>Testing<span v-if="scan.agent && scan.agent.pending && scan.agent.mode==='testing'" class="badge warn" style="margin-left:6px">{{scan.agent.pending}}</span></button>
      <button :class="{on:tab==='cve'}" @click="tab='cve'"><Icon name="bug" :size="15"/>CVE engine</button>
      <button :class="{on:tab==='cost'}" @click="tab='cost'"><Icon name="bounty" :size="15"/>AI cost</button>
      <button :class="{on:tab==='ai'}" @click="tab='ai'"><Icon name="sparkles" :size="15"/>AI report</button></div>
    <ResultsExplorer v-if="tab==='results'" :scan-id="scan.id" :program="null"/>
    <AgentPanel v-if="tab==='analysis' || tab==='testing'" :key="tab" :scan-id="scan.id" :view="tab" @switch="tab=$event"/>
    <CvePanel v-if="tab==='cve'" :scan-id="scan.id"/>
    <ScanCostPanel v-if="tab==='cost'" :scan-id="scan.id"/>
    <AIPanel v-if="tab==='ai'" :scan-id="scan.id"/>
  </div>
  <div v-else class="page"><div class="progress indet"><div></div></div></div>`,
};

// ------------------------------------------------------------------ global results
const ResultsView = {
  components: { ResultsExplorer },
  setup() {
    const programs = ref([]), program = ref(store.route.query.program || '');
    onMounted(async () => { programs.value = await guard(() => api('GET', '/api/programs')) || []; });
    return { programs, program };
  },
  template: `<div class="page">
    <div class="page-head"><div><h1>Results</h1><div class="sub">Search across everything you’ve collected. Duplicates across scans are merged.</div></div>
      <select v-model="program" style="width:auto;min-width:200px"><option value="">All programs</option><option v-for="p in programs" :key="p.handle" :value="p.handle">{{p.name}}</option></select></div>
    <ResultsExplorer :program="program || null" distinct :key="program"/>
  </div>`,
};


// ------------------------------------------------------------------ skills
const SKILL_CATS = {
  recon: { label: 'Recon Skills', icon: 'search', blurb: 'Real-world reconnaissance methodologies distilled from recently disclosed HackerOne reports. In AI-driven recon the AI (fast model) compares the target’s technology, structure and functionality with these skills, loads the ones that match and runs the tools each one prescribes, in order. Only public, unauthenticated content is in scope.' },
  analysis: { label: 'Analysis Skills', icon: 'bot', blurb: 'Loaded while the AI analyses recon results, correlates them, decides whether more recon is needed, and prepares the testing plan. Skills tied to a tool (e.g. Nuclei, SecretFinder, Arjun) are also loaded whenever that tool’s output is being interpreted, including during Testing.' },
  testing: { label: 'Testing Skills', icon: 'zap', blurb: 'Loaded while the AI plans and evaluates tests with the five testing tools (SQLmap, Dalfox, CRLFuzz, FFuf, Nuclei testing profile). General skills are always on; a tool skill loads for every tool the AI drafts, proposes or runs; real-world skills load when their vulnerability class appears; reference reports load only when the AI asks for one.' },
};
const SKILL_KINDS = [
  { id: 'general', label: 'General', text: 'The whole testing process: methodology, tool choice, safe testing, validation, impact, reporting.' },
  { id: 'tool', label: 'Tool × vulnerability', text: 'One testing tool for one vulnerability class — loaded when the AI plans or runs that tool.' },
  { id: 'real-world', label: 'Real-world vulnerabilities', text: 'Vulnerability classes distilled from disclosed HackerOne reports: how they were found, proven and judged.' },
  { id: 'technology', label: 'Technology', text: 'Stack-specific testing notes, loaded by trigger words.' },
  { id: 'report', label: 'Reference reports', text: 'Full, unmodified HackerOne reports the real-world skills are built on. Loaded only when the AI requests one.' },
];
const SkillModal = {
  props: { skill: Object, category: String },
  emits: ['close', 'saved'],
  setup(props, { emit }) {
    const f = reactive({ category: props.category || 'analysis', id: null, name: '', description: '', triggers: '', tools: '', always: false, source: '', kind: props.category === 'testing' ? 'general' : props.category === 'recon' ? 'real-world' : '', classes: '', related: '', body: '' });
    const busy = ref(false), loading = ref(!!props.skill);
    onMounted(async () => {
      if (!props.skill) return;
      const s = await guard(() => api('GET', `/api/skills/${props.skill.category}/${props.skill.id}`));
      if (s) Object.assign(f, { category: s.category, id: s.id, name: s.name, description: s.description, triggers: s.triggers.join(', '), tools: s.tools.join(', '), always: s.always, source: s.source, kind: s.kind || '', classes: (s.classes || []).join(', '), related: (s.related || []).join(', '), body: s.body });
      loading.value = false;
    });
    const save = async () => { busy.value = true; const r = await guard(() => api('POST', '/api/skills', { ...f }), 'Skill saved'); busy.value = false; if (r) emit('saved', r.category); };
    const toolIds = computed(() => store.tools.map((t) => t.id).join(', '));
    return { f, busy, loading, save, SKILL_CATS, SKILL_KINDS, toolIds };
  },
  template: `<div class="modal-bg" @click.self="$emit('close')"><div class="modal card" style="max-width:780px">
    <div class="card-head"><h2>{{skill ? 'Edit' : 'New'}} {{SKILL_CATS[f.category].label.replace(/s$/, '')}}</h2><button class="btn ghost icon sm" @click="$emit('close')"><Icon name="x"/></button></div>
    <div v-if="loading" class="progress indet"><div></div></div>
    <div v-else class="card-body stack">
      <div class="grid g2" style="gap:10px"><label class="field"><span>Name</span><input v-model="f.name" placeholder="e.g. Kubernetes dashboard analysis"></label>
        <label class="field"><span>Category</span><select v-model="f.category" :disabled="!!skill"><option value="recon">Recon</option><option value="analysis">Analysis</option><option value="testing">Testing</option></select></label></div>
      <label class="field"><span>Description</span><input v-model="f.description" placeholder="One line: what knowledge this skill gives the AI"></label>
      <div class="grid g2" style="gap:10px">
        <label class="field"><span>Triggers (comma-separated)</span><input v-model="f.triggers" placeholder="graphql, apollo"><div class="hint">Words in the collected data that make the skill relevant.</div></label>
        <label class="field"><span>Explains output of tools</span><input v-model="f.tools" placeholder="nuclei, secretfinder"><div class="hint">Loaded whenever these tools produced data. Ids: {{toolIds}}</div></label></div>
      <div v-if="f.category!=='analysis'" class="grid g2" style="gap:10px">
        <label class="field"><span>Kind</span><select v-model="f.kind"><option v-for="k in SKILL_KINDS.filter((k) => f.category==='testing' || ['general','real-world'].includes(k.id))" :key="k.id" :value="k.id">{{k.label}}</option></select><div class="hint">{{(SKILL_KINDS.find((k) => k.id === f.kind) || {}).text}}</div></label>
        <label class="field"><span>Vulnerability classes</span><input v-model="f.classes" placeholder="reflected-xss, sql-injection"></label></div>
      <label v-if="f.category==='testing'" class="field"><span>Related skills / reports (ids)</span><input v-model="f.related" placeholder="rw-reflected-xss, h1-…"></label>
      <label class="check"><input type="checkbox" v-model="f.always"><span class="small">Always load for this category (core guidance — keep it short)</span></label>
      <label class="field"><span>Source / attribution (optional)</span><input v-model="f.source" placeholder="adapted from owner/repo (license)"></label>
      <label class="field"><span>Instructions &amp; knowledge (Markdown)</span><textarea v-model="f.body" style="min-height:280px" placeholder="What the data means, how to correlate it, false positives, what to do next…"></textarea></label>
      <div class="row" style="justify-content:flex-end"><button class="btn" @click="$emit('close')">Cancel</button><button class="btn primary" :disabled="busy || !f.name || !f.body" @click="save">Save</button></div>
    </div></div></div>`,
};
const SkillsView = {
  components: { SkillModal },
  setup() {
    const list = ref(null), modal = ref(null), uploading = ref(false);
    let initial = 'analysis'; try { initial = localStorage.getItem('skillsTab') || 'analysis'; } catch (e) { /* ignore */ }
    const cat = ref(SKILL_CATS[initial] ? initial : 'analysis');
    watch(cat, (v) => { try { localStorage.setItem('skillsTab', v); } catch (e) { /* ignore */ } });
    const load = async () => { list.value = await guard(() => api('GET', '/api/skills')) || []; };
    onMounted(load);
    const shown = computed(() => (list.value || []).filter((s) => s.category === cat.value).sort((a, b) => (b.always - a.always) || a.name.localeCompare(b.name)));
    const RECON_KINDS = [{ id: 'general', label: 'General', text: 'How the AI selects and runs recon methodologies (always loaded in AI recon).' },
      { id: 'real-world', label: 'Real-world recon methodologies', text: 'One per HackerOne report: when to select it, the tool sequence, and what to look for in the results.' }];
    const groups = computed(() => cat.value === 'analysis' ? [{ id: 'all', label: '', text: '', items: shown.value }]
      : (cat.value === 'recon' ? RECON_KINDS : SKILL_KINDS).map((k) => ({ ...k, items: shown.value.filter((s) => (s.kind || 'general') === k.id) })).filter((g) => g.items.length));
    const count = (c) => (list.value || []).filter((s) => s.category === c).length;
    const toggle = async (s) => { const r = await guard(() => api('PUT', `/api/skills/${s.category}/${s.id}/enabled`, { enabled: !s.enabled })); if (r) s.enabled = !s.enabled; };
    const del = async (s) => { if (!confirm(`Delete skill "${s.name}"?`)) return; await guard(() => api('DELETE', `/api/skills/${s.category}/${s.id}`), 'Deleted'); load(); };
    const upload = async (e) => {
      const files = [...e.target.files]; if (!files.length) return; uploading.value = true;
      for (const f of files) { const fd = new FormData(); fd.append('file', f); await guard(() => api('POST', `/api/skills/upload?category=${cat.value}`, fd), `Uploaded ${f.name} to ${SKILL_CATS[cat.value].label}`); }
      uploading.value = false; e.target.value = ''; load();
    };
    const saved = (c) => { modal.value = null; if (c) cat.value = c; load(); };
    const toolName = (id) => (store.tools.find((t) => t.id === id) || {}).name || id;
    return { list, modal, uploading, toggle, del, upload, saved, fmt, cat, shown, groups, count, SKILL_CATS, toolName };
  },
  template: `<div class="page">
    <div class="page-head"><div><h1>AI Skills</h1><div class="sub">Knowledge the AI loads for its current stage. Skills never run anything; every tool request is still validated by the server and needs your approval.</div></div>
      <div class="row"><label class="btn"><Icon name="upload"/>{{uploading ? 'Uploading…' : 'Upload .md'}}<input type="file" accept=".md,.markdown,.txt,text/markdown,text/plain" multiple @change="upload" hidden></label>
        <button class="btn primary" @click="modal={new:true}"><Icon name="plus"/>New {{SKILL_CATS[cat].label.replace(/s$/, '')}}</button></div></div>
    <div class="tabs"><button v-for="(c,k) in SKILL_CATS" :key="k" :class="{on:cat===k}" @click="cat=k"><Icon :name="c.icon" :size="15"/>{{c.label}}<span class="badge" style="margin-left:6px">{{count(k)}}</span></button></div>
    <div class="card card-body small muted" style="margin-bottom:16px">{{SKILL_CATS[cat].blurb}}
      <div style="margin-top:6px">Loading order within the size budget: <b>always-on</b> → skills the AI requested → skills for tools whose output exists → trigger matches. Others are listed by name so the AI can ask for them. Files: <span class="mono">data/skills/{{cat}}/</span>.</div></div>
    <div v-if="list===null" class="progress indet"><div></div></div>
    <div v-else-if="!shown.length" class="card"><Empty :icon="SKILL_CATS[cat].icon" :title="'No ' + SKILL_CATS[cat].label.toLowerCase() + ' yet'" text="Add a skill or upload Markdown files."/></div>
    <template v-else v-for="g in groups" :key="g.id">
    <div v-if="g.label" style="margin:18px 0 8px"><h3 style="margin:0">{{g.label}} <span class="badge">{{g.items.length}}</span></h3><div class="small muted">{{g.text}}</div></div>
    <div class="grid g2">
      <div v-for="s in g.items" :key="s.key" class="card card-body" :style="{opacity: s.enabled ? 1 : .6}">
        <div class="row" style="align-items:flex-start"><label class="switch" :title="s.enabled ? 'Enabled' : 'Disabled'"><input type="checkbox" :checked="s.enabled" @change="toggle(s)"><span></span></label>
          <div style="flex:1;min-width:0"><div class="row wrap" style="gap:6px"><b>{{s.name}}</b><span v-if="s.always" class="badge accent">always on</span></div>
            <div class="small muted" style="margin-top:3px">{{s.description}}</div>
            <div v-if="s.tools.length" class="row wrap small" style="gap:4px;margin-top:8px"><span class="muted">{{s.kind==='tool' ? 'tool:' : s.category==='recon' ? 'tools to run:' : s.kind==='real-world' ? 'tools involved:' : 'tool output:'}}</span><span v-for="t in s.tools" :key="t" class="tag warm">{{toolName(t)}}</span></div>
            <div v-if="s.triggers.length" class="row wrap small" style="gap:4px;margin-top:6px"><span class="muted">triggers:</span><span v-for="t in s.triggers.slice(0,10)" :key="t" class="tag cool">{{t}}</span><span v-if="s.triggers.length>10" class="faint">+{{s.triggers.length-10}}</span></div>
            <div v-if="s.report" class="small" style="margin-top:6px"><a :href="'https://hackerone.com/reports/' + s.report.replace(/\D/g, '')" target="_blank" rel="noopener noreferrer">{{s.report}}</a><span v-if="s.disclosed" class="faint"> · disclosed {{s.disclosed}}</span><span v-if="s.vuln" class="muted"> · {{s.vuln}}</span></div>
            <div v-if="s.tech" class="small muted" style="margin-top:4px">Target type: {{s.tech}}</div>
            <div v-if="s.classes && s.classes.length" class="row wrap small" style="gap:4px;margin-top:6px"><span class="muted">classes:</span><span v-for="t in s.classes" :key="t" class="tag">{{t}}</span></div>
            <div v-if="s.related && s.related.length" class="row wrap small" style="gap:4px;margin-top:6px"><span class="muted">related:</span><span v-for="t in s.related" :key="t" class="tag mono">{{t}}</span></div>
            <div v-if="s.source" class="small faint" style="margin-top:6px">Source: {{s.source}}</div>
            <div class="small faint" style="margin-top:4px">{{s.kind==='report' ? 'reports/' : ''}}{{s.id}}.md · {{(s.size/1024).toFixed(1)}} KB · updated {{fmt.ago(s.updated)}}</div></div>
          <button class="btn ghost sm" @click="modal=s">Edit</button><button class="btn ghost sm icon danger" @click="del(s)" title="Delete"><Icon name="trash" :size="15"/></button></div>
      </div></div>
    </template>
    <SkillModal v-if="modal" :skill="modal.id ? modal : null" :category="cat" @close="modal=null" @saved="saved"/>
  </div>`,
};

// ------------------------------------------------------------------ settings
const SettingsView = {
  components: { AiCostSettings },
  setup() {
    const s = ref(null), h1user = ref(''), h1token = ref(''), aikey = ref(''), model = ref(''), headers = ref(''), rate = ref(50), threads = ref(10);
    const autoApproveRecon = ref(false);
    const orFast = ref(''), aiFast = ref(''), routing = reactive({ recon: 'fast', analysis: 'strong', testing: 'fast' }), escalation = ref(true);
    const provider = ref('openrouter'), orKey = ref(''), orModel = ref(''), maxTurns = ref(6), autoApprove = ref(false), aiAuto = ref(true), models = ref([]), testingAI = ref(false);
    const pwCur = ref(''), pwNew = ref(''), testing = ref(false), wordlists = ref([]), uploading = ref(false);
    const load = async () => {
      s.value = await guard(() => api('GET', '/api/settings'));
      if (s.value) { provider.value = s.value.ai_provider; orModel.value = s.value.openrouter_model; maxTurns.value = s.value.agent_max_turns; autoApprove.value = s.value.agent_auto_approve; autoApproveRecon.value = s.value.agent_auto_approve_recon; aiAuto.value = s.value.ai_auto_default; orFast.value = s.value.openrouter_model_fast || ''; aiFast.value = s.value.ai_model_fast || ''; Object.assign(routing, s.value.model_routing || {}); escalation.value = s.value.model_escalation !== false; }
      if (s.value) { h1user.value = s.value.h1_username; model.value = s.value.ai_model; headers.value = (s.value.default_headers || []).join('\n'); rate.value = s.value.default_rate_limit; threads.value = s.value.default_threads; }
      const t = await guard(() => api('GET', '/api/tools')); if (t) wordlists.value = t.wordlists;
    };
    onMounted(load);
    const saveH1 = async () => { s.value = await guard(() => api('PUT', '/api/settings', { h1_username: h1user.value, h1_token: h1token.value }), 'HackerOne credentials saved') || s.value; h1token.value = ''; };
    const testH1 = async () => { testing.value = true; const r = await guard(() => api('POST', '/api/settings/test-h1')); testing.value = false; if (r) toast(r.message, r.ok ? 'ok' : 'bad'); };
    const saveAI = async () => {
      if (((autoApprove.value && !s.value.agent_auto_approve) || (autoApproveRecon.value && !s.value.agent_auto_approve_recon)) && !confirm('Auto-approve lets the AI run tools without asking you. Scope, option and rate-limit validation still apply. Enable it?')) return;
      const body = { ai_provider: provider.value, openrouter_api_key: orKey.value, openrouter_model: orModel.value.trim(), ai_api_key: aikey.value, ai_model: model.value,
        agent_max_turns: +maxTurns.value || 6, agent_auto_approve: autoApprove.value, agent_auto_approve_recon: autoApproveRecon.value, ai_auto_default: aiAuto.value,
        openrouter_model_fast: orFast.value.trim(), ai_model_fast: aiFast.value.trim() };
      s.value = await guard(() => api('PUT', '/api/settings', body), 'AI settings saved') || s.value; aikey.value = ''; orKey.value = '';
    };
    const testAI = async () => { testingAI.value = true; const r = await guard(() => api('POST', '/api/settings/test-ai')); testingAI.value = false; if (r) toast(r.message, r.ok ? 'ok' : 'bad'); };
    const loadModels = async () => { if (!models.value.length) models.value = await api('GET', '/api/ai/models').catch(() => []) || []; };
    const modelInfo = computed(() => models.value.find((m) => m.id === orModel.value));
    const fastInfo = computed(() => models.value.find((m) => m.id === orFast.value));
    const price = (v) => v == null ? '?' : '$' + (parseFloat(v) * 1e6).toFixed(2);
    const saveDefaults = async () => { s.value = await guard(() => api('PUT', '/api/settings', { default_headers: headers.value.split('\n').map((x) => x.trim()).filter(Boolean), default_rate_limit: +rate.value, default_threads: +threads.value }), 'Defaults saved') || s.value; };
    const changePw = async () => { const r = await guard(() => api('POST', '/api/password', { current: pwCur.value, new: pwNew.value }), 'Password changed'); if (r) { pwCur.value = ''; pwNew.value = ''; } };
    const clear = async (k) => { if (!confirm('Remove this secret?')) return; await guard(() => api('DELETE', '/api/settings/' + k), 'Removed'); load(); };
    const upload = async (e) => {
      const f = e.target.files[0]; if (!f) return; uploading.value = true;
      const fd = new FormData(); fd.append('file', f);
      await guard(() => api('POST', '/api/wordlists', fd), 'Wordlist uploaded'); uploading.value = false; e.target.value = ''; load();
    };
    const logout = async () => { await api('POST', '/api/logout').catch(() => {}); store.authed = false; if (ws) ws.close(); };
    return { s, h1user, h1token, aikey, model, headers, rate, threads, pwCur, pwNew, testing, saveH1, testH1, saveAI, saveDefaults, changePw, clear, wordlists, upload, uploading, logout,
      provider, orKey, orModel, maxTurns, autoApprove, autoApproveRecon, aiAuto, models, testingAI, testAI, loadModels, modelInfo, price, orFast, aiFast, routing, escalation, fastInfo };
  },
  template: `<div class="page" v-if="s">
    <div class="page-head"><div><h1>Settings</h1><div class="sub">Connections, defaults and security.</div></div><button class="btn" @click="logout"><Icon name="logout"/>Sign out</button></div>
    <div class="grid g2">
      <div class="card"><div class="card-head"><h2>HackerOne</h2><span class="badge" :class="s.h1_token_set?'ok':'warn'">{{s.h1_token_set ? 'connected' : 'not set'}}</span></div>
        <div class="card-body stack">
          <div class="small muted">Create an API token at <a href="https://hackerone.com/settings/api_token/edit" target="_blank" rel="noopener noreferrer">hackerone.com → Settings → API Token</a>. The identifier is your username.</div>
          <label class="field"><span>API username (identifier)</span><input v-model="h1user" autocomplete="off"></label>
          <label class="field"><span>API token</span><input v-model="h1token" type="password" autocomplete="new-password" :placeholder="s.h1_token_set ? 'saved ('+s.h1_token_hint+') — leave blank to keep' : ''"></label>
          <div class="row wrap"><button class="btn primary" @click="saveH1">Save</button><button class="btn" @click="testH1" :disabled="testing || !s.h1_token_set"><Icon v-if="testing" name="loader" spin/>Test connection</button>
            <span class="spacer"></span><button v-if="s.h1_token_set" class="btn ghost sm danger" @click="clear('h1_token')">Remove token</button></div>
        </div></div>
      <div class="card"><div class="card-head"><h2>AI provider</h2><span class="badge" :class="s.ai_configured?'ok':'warn'">{{s.ai_configured ? 'configured' : 'not set'}}</span></div>
        <div class="card-body stack">
          <label class="field"><span>Provider</span><select v-model="provider"><option value="openrouter">OpenRouter (recommended)</option><option value="anthropic">Anthropic (direct)</option></select></label>
          <template v-if="provider==='openrouter'">
            <div class="small muted">Create a key at <a href="https://openrouter.ai/settings/keys" target="_blank" rel="noopener noreferrer">openrouter.ai → Keys</a>. The key is stored only on this server. It is never sent back to the browser or written to logs.</div>
            <label class="field"><span>OpenRouter API key</span><input v-model="orKey" type="password" autocomplete="new-password" :placeholder="s.openrouter_api_key_set ? 'saved ('+s.openrouter_api_key_hint+'): leave blank to keep' : 'sk-or-…'"></label>
            <label class="field"><span>Pro model ID (deep reasoning — used only when a task needs it)</span><input v-model="orModel" list="or-models" @focus="loadModels" placeholder="provider/model, e.g. anthropic/… or openai/…" autocomplete="off">
              <datalist id="or-models"><option v-for="m in models" :key="m.id" :value="m.id">{{m.name}}</option></datalist>
              <div class="hint" v-if="modelInfo">{{modelInfo.name}} · {{(modelInfo.context_length||0).toLocaleString()}} tokens context · {{price(modelInfo.prompt)}} in / {{price(modelInfo.completion)}} out per 1M tokens</div>
              <div class="hint" v-else>Start typing to search OpenRouter's model list. Choose a strong reasoning model with a long context window (100k+ tokens).</div></label>
            <label class="field"><span>Flash model ID (default for most AI work)</span><input v-model="orFast" list="or-models" @focus="loadModels" placeholder="deepseek/deepseek-v4.1-flash-1017" autocomplete="off">
              <div class="hint" v-if="fastInfo">{{fastInfo.name}} · {{(fastInfo.context_length||0).toLocaleString()}} tokens context · {{price(fastInfo.prompt)}} in / {{price(fastInfo.completion)}} out per 1M tokens</div>
              <div class="hint" v-else>Default: DeepSeek V4.1 Flash (deepseek/deepseek-v4.1-flash-1017). The alias ~deepseek/deepseek-flash-latest always follows the newest Flash.</div></label>
          </template>
          <template v-else>
            <label class="field"><span>Anthropic API key</span><input v-model="aikey" type="password" autocomplete="new-password" :placeholder="s.ai_api_key_set ? 'saved ('+s.ai_api_key_hint+'): leave blank to keep' : 'sk-ant-…'"></label>
            <label class="field"><span>Model</span><input v-model="model" placeholder="claude-opus-5-5"></label>
            <label class="field"><span>Fast model (Recon/Testing; blank = same model)</span><input v-model="aiFast" placeholder="claude-haiku-5-5"></label>
          </template>
          <div class="hint">The Model Router picks the model per task (see AI costs &amp; routing below): Flash by default, Pro only for conflicts, high-impact findings, complex CVEs or final assessments.</div>
          <div class="cat" style="margin-top:6px">AI workflow (Analysis ⇄ Recon → Testing)</div>
          <label class="check"><input type="checkbox" v-model="aiAuto"><span class="small">Start the AI automatically when recon finishes (default for new scans)</span></label>
          <label class="field"><span>Max AI turns per session</span><input type="number" min="1" max="30" v-model.number="maxTurns"><div class="hint">Each turn: the AI analyses, picks a stage (analysis / testing / done), proposes recon requests or tests, you approve, they run, and the results go back to the AI.</div></label>
          <label class="check"><input type="checkbox" v-model="autoApproveRecon"><span class="small">Auto-approve the AI's recon requests</span></label>
          <label class="check"><input type="checkbox" v-model="autoApprove"><span class="small">Auto-approve the AI's planned tests</span></label>
          <div class="hint">Both off by default: nothing runs without your approval. Scope, option and rate-limit validation always apply.</div>
          <div class="row wrap"><button class="btn primary" @click="saveAI">Save</button><button class="btn" @click="testAI" :disabled="testingAI"><Icon v-if="testingAI" name="loader" spin/>Test connection</button>
            <span class="spacer"></span>
            <button v-if="provider==='openrouter' && s.openrouter_api_key_set" class="btn ghost sm danger" @click="clear('openrouter_api_key')">Remove key</button>
            <button v-if="provider==='anthropic' && s.ai_api_key_set" class="btn ghost sm danger" @click="clear('ai_api_key')">Remove key</button></div>
          <div class="hint">Test checks the saved key and model, so save first. The test itself sends no recon data.</div>
        </div></div>
      <AiCostSettings/>
      <div class="card"><div class="card-head"><h2>Scan defaults</h2></div>
        <div class="card-body stack">
          <div class="grid g2" style="gap:10px"><label class="field"><span>Rate limit (req/s)</span><input type="number" v-model.number="rate" min="1"></label>
            <label class="field"><span>Threads</span><input type="number" v-model.number="threads" min="1"></label></div>
          <label class="field"><span>Default headers (one per line)</span><textarea v-model="headers" placeholder="X-Bug-Bounty: yourh1username"></textarea>
            <div class="hint">Pre-filled in every new scan. Many programs ask for an identifying header.</div></label>
          <div><button class="btn primary" @click="saveDefaults">Save defaults</button></div>
        </div></div>
      <div class="card"><div class="card-head"><h2>Wordlists</h2><label class="btn sm"><Icon name="upload" :size="14"/>{{uploading?'Uploading…':'Upload .txt'}}<input type="file" accept=".txt,text/plain" @change="upload" hidden></label></div>
        <div style="max-height:300px;overflow:auto"><div v-for="w in wordlists" :key="w.path" class="list-item" style="padding:8px 18px"><span class="mono" style="flex:1;min-width:0" >{{w.path}}</span><span class="small muted">{{w.lines.toLocaleString()}} lines</span></div></div></div>
      <div class="card"><div class="card-head"><h2>Password</h2></div>
        <div class="card-body stack">
          <label class="field"><span>Current password</span><input type="password" v-model="pwCur" autocomplete="current-password"></label>
          <label class="field"><span>New password (min 10 chars)</span><input type="password" v-model="pwNew" autocomplete="new-password"></label>
          <div><button class="btn primary" :disabled="pwNew.length<10 || !pwCur" @click="changePw">Change password</button></div>
        </div></div>
    </div>
  </div>`,
};

// ------------------------------------------------------------------ shell
const NAV = [
  { name: 'dash', path: '/', label: 'Dashboard', icon: 'home' },
  { name: 'programs', path: '/programs', label: 'Programs', icon: 'target', match: ['program'] },
  { name: 'scans', path: '/scans', label: 'Scans', icon: 'radar', match: ['scan', 'new'] },
  { name: 'results', path: '/results', label: 'Results', icon: 'db' },
  { name: 'skills', path: '/skills', label: 'Skills', icon: 'book' },
  { name: 'settings', path: '/settings', label: 'Settings', icon: 'settings' },
];
const App = {
  components: { LoginView, DashView, ProgramsView, ProgramView, ScanBuilder, ScansView, ScanView, ResultsView, SettingsView, SkillsView },
  setup() {
    onMounted(async () => {
      parseRoute();
      const r = await api('GET', '/api/me').catch(() => ({ authenticated: false }));
      store.authed = r.authenticated;
      if (store.authed) { connectWS(); const t = await api('GET', '/api/tools').catch(() => null); if (t) { store.tools = t.tools; store.wordlists = t.wordlists; } }
    });
    watch(() => store.authed, async (v) => { if (v) { const t = await api('GET', '/api/tools').catch(() => null); if (t) { store.tools = t.tools; store.wordlists = t.wordlists; } } });
    const view = computed(() => ({ dash: 'DashView', programs: 'ProgramsView', program: 'ProgramView', new: 'ScanBuilder', scans: 'ScansView', scan: 'ScanView', results: 'ResultsView', settings: 'SettingsView', skills: 'SkillsView' })[store.route.name]);
    const isActive = (n) => store.route.name === n.name || (n.match || []).includes(store.route.name);
    const running = computed(() => Object.values(store.scans).filter((s) => LIVE_SCAN.includes(s.status)).length);
    const applyTheme = () => { if (store.theme === 'auto') document.documentElement.removeAttribute('data-theme'); else document.documentElement.setAttribute('data-theme', store.theme); };
    applyTheme();
    const cycleTheme = () => { store.theme = { auto: 'dark', dark: 'light', light: 'auto' }[store.theme]; localStorage.setItem('theme', store.theme); applyTheme(); };
    const routeKey = computed(() => store.route.name + JSON.stringify(store.route.params));
    return { store, view, NAV, isActive, running, cycleTheme, routeKey };
  },
  template: `<template v-if="store.authed===false"><LoginView/></template>
  <div v-else-if="store.authed" class="app">
    <aside class="sidebar">
      <div class="brand"><div class="logo"><Icon name="radar" :size="17"/></div>ReconAI</div>
      <nav class="nav"><a v-for="n in NAV" :key="n.name" :href="'#'+n.path" :class="{active:isActive(n)}"><Icon :name="n.icon"/>{{n.label}}
        <span v-if="n.name==='scans' && running" class="badge accent">{{running}}</span></a></nav>
      <div class="foot"><span class="dot" :class="store.wsOk?'ok':'bad'"></span>{{store.wsOk ? 'Live' : 'Reconnecting…'}}<span class="spacer"></span>
        <button class="btn ghost sm icon" @click="cycleTheme" :title="'Theme: '+store.theme"><Icon :name="store.theme==='light'?'sun':'moon'" :size="15"/></button></div>
    </aside>
    <main class="main">
      <div class="topbar"><div class="brand"><div class="logo" style="width:26px;height:26px"><Icon name="radar" :size="15"/></div>ReconAI</div>
        <div class="right"><span class="dot" :class="store.wsOk?'ok':'bad'" style="align-self:center;margin-right:6px"></span>
          <button class="btn ghost sm icon" @click="cycleTheme"><Icon :name="store.theme==='light'?'sun':'moon'" :size="16"/></button></div></div>
      <component :is="view" :key="routeKey"/>
    </main>
    <nav class="bottomnav"><a v-for="n in NAV" :key="n.name" :href="'#'+n.path" :class="{active:isActive(n)}"><Icon :name="n.icon" :size="21"/>{{n.label}}
      <span v-if="n.name==='scans' && running" class="dot live"></span></a></nav>
  </div>
  <div class="toasts"><div v-for="t in store.toasts" :key="t.id" class="toast" :class="t.kind">{{t.msg}}</div></div>`,
};

const app = createApp(App);
app.component('Icon', Icon); app.component('Empty', Empty); app.component('StatusBadge', StatusBadge);
app.config.globalProperties.navigator = window.navigator;
app.mount('#app');
