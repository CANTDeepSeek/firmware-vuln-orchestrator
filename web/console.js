'use strict';

/* ================================================================
 * Oracle 控制台 — 纯静态前端（无构建、无依赖）
 * 所有数据走同源 /api：目标列表、运行视图 view、命令、对话、报告。
 * 用 textContent/ esc() 转义所有来自后端与用户的文本。
 * ================================================================ */

const PHASES = [
  ['intake', '建档'], ['recon', '侦察'], ['marking', '标记'], ['analysis', '分析'],
  ['judging', '评审'], ['audit', '审计'], ['reporting', '成文'], ['done', '已交付'],
];

const TABS = [
  ['overview', '总览'], ['tasks', '任务'], ['chains', '链路'], ['code', '代码'],
  ['audit', '审计与发现'], ['oversight', '监督'], ['report', '报告'], ['chat', '对话'],
  ['prompts', '提示词'], ['logs', '日志'],
];

function freshCode() {
  return {
    loaded: false, loading: false, error: '',
    files: [], fileTotal: 0, fileKind: 'all', fileQ: '',
    funcs: [], fnTotal: 0, fnQuery: '', fnLoaded: false,
    file: '', name: '', code: null, raw: null,
    tree: null, treeOpen: false, treeBusy: false,
  };
}

const S = {
  targets: [],
  activeTargetId: null,
  eid: null,
  view: null,
  tab: 'overview',
  taskFilter: 'all',
  taskQuery: '',
  expanded: new Set(),
  chatDraft: '',
  sending: false,
  lastRendered: '',
  showTargetForm: false,
  code: freshCode(),
  stream: null,
  prompts: { loaded: false, loading: false, items: [], total: 0, limit: 100, detail: {}, open: new Set(), err: '' },
  usage: null,
  goalOpen: null,
};

const $ = (sel, root = document) => root.querySelector(sel);
const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => (
  { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]
));

/* ---------------- 小工具 ---------------- */

async function api(path, opts = {}) {
  const method = opts.method || 'GET';
  const init = { method, headers: {} };
  if (opts.body !== undefined) {
    init.headers['Content-Type'] = 'application/json';
    init.body = JSON.stringify(opts.body);
  }
  let res;
  try {
    res = await fetch(path, init);
  } catch (e) {
    throw new Error('无法连接后端：' + e.message);
  }
  const text = await res.text();
  let data = text;
  try { data = text ? JSON.parse(text) : {}; } catch (_) { /* 保留原文本 */ }
  if (!res.ok) {
    const err = data && data.error;
    const msg = (err && (err.message || err.code)) || (typeof data === 'string' ? data : res.statusText);
    throw new Error(msg || ('HTTP ' + res.status));
  }
  return data;
}

let toastTimer = null;
function toast(msg, kind = 'info') {
  const el = $('#toast');
  el.textContent = msg;
  el.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { el.hidden = true; }, kind === 'bad' ? 5200 : 2800);
}

const fmtTime = (v) => {
  if (!v) return '';
  const d = new Date(v);
  return isNaN(d.getTime()) ? String(v)
    : d.toLocaleString('zh-CN', { hour12: false, month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' });
};
const fmtPct = (v) => (v === null || v === undefined || v === '' || isNaN(Number(v)))
  ? '—' : Math.round(Number(v) * 100) + '%';
const phaseLabel = (p) => (PHASES.find((x) => x[0] === p) || [p, p])[1];
const statusCls = (s) => ({
  done: 'ok', running: 'info', queued: 'muted', failed: 'bad', blocked: 'warn',
  paused: 'warn', error: 'bad', idle: 'muted',
}[s] || 'muted');
const gateCls = (s) => ({ pass: 'ok', forced: 'warn', fail: 'bad', pending: 'muted', reopened: 'warn' }[s] || 'muted');
const verdictCls = (v) => ({ pass: 'ok', fail: 'bad', 'needs-fix': 'warn' }[v] || 'muted');
const sevCls = (s) => ({
  critical: 'bad', high: 'bad', medium: 'warn', low: 'info', info: 'muted',
}[s] || 'muted');
const gradeOf = (t) => {
  const n = Number(t);
  if (!isFinite(n) || t === null || t === undefined) return '';
  return n >= 85 ? 'A' : n >= 70 ? 'B' : n >= 55 ? 'C' : n >= 40 ? 'D' : 'E';
};
const confLabel = (v) => ({ low: '低', medium: '中', high: '高' }[v] || v || '—');
const fmtSize = (n) => {
  const v = Number(n) || 0;
  if (v >= 1024 * 1024) return (v / 1024 / 1024).toFixed(1) + ' MB';
  if (v >= 1024) return (v / 1024).toFixed(1) + ' KB';
  return v + ' B';
};
const fmtNum = (n) => {
  const v = Number(n) || 0;
  try { return v.toLocaleString('en-US'); } catch (_) { return String(Math.round(v)); }
};
const fmtTok = (n) => {
  const v = Number(n) || 0;
  if (v >= 1e9) return (v / 1e9).toFixed(2) + 'B';
  if (v >= 1e6) return (v / 1e6).toFixed(2) + 'M';
  if (v >= 1e4) return (v / 1e3).toFixed(1) + 'k';
  if (v >= 1e3) return (v / 1e3).toFixed(2) + 'k';
  return String(v);
};
// 今日 token 超过这个数，顶栏徽章变黄提醒控成本
const TOKEN_HOT_LIMIT = 300000;

/* ---------------- 数据加载 ---------------- */

async function loadRuntimeBadge() {
  const badge = $('#runtime-badge');
  try {
    const h = await api('/api/health');
    const rt = h.runtime || {};
    if (!rt.kind || rt.kind === 'mock') {
      badge.textContent = '离线规则 · mock';
      badge.className = 'pill muted';
    } else if (rt.ready) {
      badge.textContent = rt.kind + ' · 真模型';
      badge.className = 'pill ok';
    } else {
      badge.textContent = rt.kind + ' · 未就绪';
      badge.className = 'pill warn';
    }
  } catch (e) {
    badge.textContent = '后端未连接';
    badge.className = 'pill bad';
  }
}

/* ---------------- Token 用量（顶栏徽章 + 明细弹窗） ---------------- */

function usageZero() {
  return { calls: 0, tokensIn: 0, tokensOut: 0, tokens: 0 };
}

function renderTokenBadge() {
  const el = $('#token-badge');
  if (!el) return;
  const u = S.usage;
  if (!u) { el.textContent = 'Token …'; el.className = 'token-pill'; return; }
  const run = u.engagement || usageZero();
  const today = u.today || usageZero();
  const total = u.total || usageZero();
  const hour = u.lastHour || usageZero();
  const hot = (today.tokens || 0) >= TOKEN_HOT_LIMIT;
  el.className = 'token-pill' + (hot ? ' hot' : '');
  el.innerHTML = `本单 <b>${esc(fmtTok(run.tokens))}</b><span class="tp-sep">·</span>今日 <b class="tp-today">${esc(fmtTok(today.tokens))}</b> tok`;
  el.title = [
    'Token 用量（点击看明细）',
    `本单：${fmtNum(run.tokens)}（入 ${fmtNum(run.tokensIn)} / 出 ${fmtNum(run.tokensOut)}，${fmtNum(run.calls)} 次调用）`,
    `今日：${fmtNum(today.tokens)}（入 ${fmtNum(today.tokensIn)} / 出 ${fmtNum(today.tokensOut)}）`,
    `近 1 小时：${fmtNum(hour.tokens)}`,
    `累计：${fmtNum(total.tokens)}（${fmtNum(total.calls)} 次调用）`,
  ].join('\n');
}

async function loadUsage() {
  try {
    const q = S.eid ? ('?eid=' + encodeURIComponent(S.eid)) : '';
    S.usage = await api('/api/usage' + q);
  } catch (_) { /* 保留上次数据 */ }
  renderTokenBadge();
}

function usageBars(list, labelOf) {
  const total = (list || []).reduce((acc, it) => acc + (Number(it.tokens) || 0), 0) || 1;
  return (list || []).map((it) => {
    const pct = Math.round(((Number(it.tokens) || 0) / total) * 100);
    return `<tr>
      <td>${esc(labelOf(it))}</td>
      <td>${esc(fmtNum(it.calls))}</td>
      <td>${esc(fmtNum(it.tokensIn))}</td>
      <td>${esc(fmtNum(it.tokensOut))}</td>
      <td><b>${esc(fmtNum(it.tokens))}</b></td>
      <td style="min-width:90px"><div class="progress" style="margin:0"><div class="progress-bar" style="width:${pct}%"></div></div><span class="muted small">${pct}%</span></td>
    </tr>`;
  }).join('');
}

async function openUsageModal() {
  $('#modal-title').textContent = 'Token 用量（成本控制）';
  $('#modal-body').innerHTML = '<div class="muted small">加载中…</div>';
  $('#modal').hidden = false;
  let u;
  try {
    u = await api('/api/usage' + (S.eid ? ('?eid=' + encodeURIComponent(S.eid)) : ''));
    S.usage = u;
    renderTokenBadge();
  } catch (e) {
    $('#modal-body').innerHTML = `<div class="banner bad">加载用量失败：${esc(e.message)}</div>`;
    return;
  }
  const run = u.engagement || usageZero();
  const today = u.today || usageZero();
  const hour = u.lastHour || usageZero();
  const total = u.total || usageZero();
  const card = (label, b, main = false) => `<div class="usage-card ${main ? 'main' : ''}">
    <div class="uc-label">${esc(label)}</div>
    <div class="uc-value">${esc(fmtNum(b.tokens))}</div>
    <div class="uc-sub">入 ${esc(fmtNum(b.tokensIn))} · 出 ${esc(fmtNum(b.tokensOut))} · ${esc(fmtNum(b.calls))} 次</div>
  </div>`;
  const kindRows = usageBars(u.byKind || [], (it) => `${it.kind || '—'}${it.role ? ' / ' + it.role : ''}`);
  const modelRows = usageBars(u.byModel || [], (it) => it.model || '（未记录）');
  const recent = u.recent || [];
  $('#modal-body').innerHTML = `
    <div class="modal-sec">
      <div class="sec-title" style="margin-top:0">实时消耗</div>
      <div class="usage-hero">
        ${card('本单（当前运行）', run, true)}
        ${card('今日', today)}
        ${card('近 1 小时', hour)}
        ${card('累计（全部运行）', total)}
      </div>
      <div class="muted small">口径：只统计真正发到模型接口的请求（mock / 离线规则不计）；重试也会真实计费。今日 ≥ ${esc(fmtTok(TOKEN_HOT_LIMIT))} tok 时顶栏徽章变黄提醒。</div>
    </div>
    <div class="modal-sec">
      <div class="sec-title">按调用类型（阶段 / 角色）</div>
      ${kindRows ? `<div class="table-wrap"><table class="table">
        <thead><tr><th>类型 / 角色</th><th>次数</th><th>输入</th><th>输出</th><th>合计</th><th>占比</th></tr></thead>
        <tbody>${kindRows}</tbody></table></div>` : '<div class="muted small">还没有用量记录</div>'}
    </div>
    <div class="modal-sec">
      <div class="sec-title">按模型</div>
      ${modelRows ? `<div class="table-wrap"><table class="table">
        <thead><tr><th>模型</th><th>次数</th><th>输入</th><th>输出</th><th>合计</th><th>占比</th></tr></thead>
        <tbody>${modelRows}</tbody></table></div>` : '<div class="muted small">还没有用量记录</div>'}
    </div>
    <div class="modal-sec">
      <div class="sec-title">最近 ${recent.length} 次调用</div>
      ${recent.length ? `<div class="table-wrap"><table class="table">
        <thead><tr><th>时间</th><th>类型 / 角色</th><th>模型</th><th>输入</th><th>输出</th><th>耗时</th></tr></thead>
        <tbody>${recent.map((r) => `<tr>
          <td class="mono">${esc(fmtTime(r.at))}</td>
          <td>${esc(r.kind || '—')}${r.role ? ' / ' + esc(r.role) : ''}</td>
          <td class="mono">${esc(r.model || '—')}</td>
          <td>${esc(fmtNum(r.tokensIn))}</td>
          <td>${esc(fmtNum(r.tokensOut))}</td>
          <td class="mono">${esc(Number(r.elapsedMs || 0) >= 1000 ? (Number(r.elapsedMs) / 1000).toFixed(1) + 's' : (Number(r.elapsedMs) || 0) + 'ms')}</td>
        </tr>`).join('')}</tbody></table></div>` : '<div class="muted small">还没有用量记录</div>'}
    </div>`;
}

async function loadTargets() {
  const data = await api('/api/targets');
  S.targets = Array.isArray(data.targets) ? data.targets : [];
  if (S.activeTargetId && !S.targets.some((t) => t.id === S.activeTargetId)) S.activeTargetId = null;
  if (!S.activeTargetId) S.activeTargetId = data.activeTargetId || (S.targets[0] && S.targets[0].id) || null;
}

async function refreshView() {
  if (!S.eid) return;
  try {
    S.view = await api(`/api/engagements/${encodeURIComponent(S.eid)}/view`);
  } catch (e) {
    S.view = null;
  }
}

async function selectEngagement(eid) {
  if (S.eid !== eid) {
    S.code = freshCode();
    S.expanded = new Set();
    S.taskFilter = 'all';
    S.taskQuery = '';
  }
  S.eid = eid;
  S.view = null;
  S.lastRendered = '';
  connectStream();
  await refreshView();
  renderAll();
}

/* SSE：有事件就尽快刷新视图（轮询仍保留，作兜底） */
let streamTimer = null;
function disconnectStream() {
  if (S.stream) {
    try { S.stream.close(); } catch (_) { /* 忽略 */ }
    S.stream = null;
  }
}
function connectStream() {
  disconnectStream();
  if (!S.eid || typeof EventSource === 'undefined') return;
  // ?live=0 可关闭 SSE 推送（只靠轮询），排障/截图时用
  if (new URLSearchParams(location.search).get('live') === '0') return;
  try {
    const es = new EventSource(`/api/engagements/${encodeURIComponent(S.eid)}/stream`);
    S.stream = es;
    es.onmessage = (ev) => {
      let data = null;
      try { data = JSON.parse(ev.data); } catch (_) { return; }
      if (!data || data.type === 'snapshot') return;
      clearTimeout(streamTimer);
      streamTimer = setTimeout(() => { poll(); }, 500);
    };
    es.onerror = () => { /* 断线由浏览器自动重连，轮询兜底 */ };
  } catch (_) { /* 忽略 */ }
}

async function openTarget(tid) {
  S.activeTargetId = tid;
  const t = S.targets.find((x) => x.id === tid);
  const runs = (t && t.engagements) || [];
  if (!runs.length) {
    disconnectStream();
    S.eid = null;
    S.view = null;
    S.lastRendered = '';
    S.code = freshCode();
    renderAll();
    return;
  }
  const keep = runs.some((r) => r.id === S.eid) ? S.eid : runs[0].id;
  await selectEngagement(keep);
}

async function poll() {
  if (!S.eid || S.sending) return;
  loadUsage();
  // 「提示词」页签：轮询只拉列表（轻量），有变化才重画；全文按需取
  if (S.tab === 'prompts') {
    const before = JSON.stringify(S.prompts.items);
    await loadPrompts();
    if (JSON.stringify(S.prompts.items) !== before) renderPanel();
  }
  const sigBefore = S.lastRendered;
  await refreshView();
  if (!S.view) return;
  if (JSON.stringify(S.view) === sigBefore) return;
  const ae = document.activeElement;
  if (ae && (ae.tagName === 'INPUT' || ae.tagName === 'TEXTAREA') && ae.closest('#panel')) {
    renderStatusBar();
    return;
  }
  const keepFilter = S.taskFilter;
  const keepQuery = S.taskQuery;
  const keepDraft = S.chatDraft;
  renderAll();
  S.taskFilter = keepFilter;
  S.taskQuery = keepQuery;
  S.chatDraft = keepDraft;
}

/* ---------------- 动作 ---------------- */

async function afterAction() {
  await refreshView();
  try { await loadTargets(); } catch (_) { /* 忽略侧栏刷新失败 */ }
  renderAll();
}

async function callEndpoint(name) {
  if (!S.eid) return;
  try {
    await api(`/api/engagements/${encodeURIComponent(S.eid)}/${name}`, { method: 'POST', body: {} });
    toast('已发送：' + name, 'ok');
  } catch (e) {
    toast('失败：' + e.message, 'bad');
  }
  await afterAction();
}

const ACTION_LABELS = {
  'phase.advance': '推进到下一阶段', 'report.build': '生成报告', 'gap.round': '补漏轮',
  'mark.plan': '进入标记阶段', 'recon.crosscheck': '补交叉核对', 'gate.force': '强制放行',
  'audit.run': '跑审计', 'judge.run': '跑评分',
};

async function callCommand(action, params) {
  if (!S.eid) return;
  try {
    await api(`/api/engagements/${encodeURIComponent(S.eid)}/command`, {
      method: 'POST', body: { action, params: params || {} },
    });
    toast('已提交：' + (ACTION_LABELS[action] || action), 'ok');
  } catch (e) {
    toast('失败：' + e.message, 'bad');
  }
  await afterAction();
}

async function onCreateTarget(ev) {
  ev.preventDefault();
  const form = ev.target;
  const fd = new FormData(form);
  const payload = {};
  ['brand', 'model', 'version', 'artifactsDir', 'binaryPath', 'notes'].forEach((k) => {
    const v = String(fd.get(k) || '').trim();
    if (k === 'brand' || v) payload[k] = v;
  });
  if (!payload.brand) { toast('品牌必填', 'bad'); return; }
  try {
    const res = await api('/api/targets', { method: 'POST', body: payload });
    toast('目标已创建', 'ok');
    S.showTargetForm = false;
    form.hidden = true;
    form.reset();
    await loadTargets();
    const newId = res && res.target && res.target.id;
    if (newId) S.activeTargetId = newId;
    S.eid = null;
    S.view = null;
    S.lastRendered = '';
    renderAll();
  } catch (e) {
    toast('创建失败：' + e.message, 'bad');
  }
}

async function onCreateRun() {
  const t = S.targets.find((x) => x.id === S.activeTargetId) || S.targets[0];
  if (!t) { toast('请先新建一个目标', 'bad'); return; }
  const mode = $('#run-mode').value || 'auto';
  try {
    const created = await api('/api/engagements', { method: 'POST', body: { targetId: t.id, mode } });
    const eid = created && created.engagement && created.engagement.id;
    if (!eid) throw new Error('返回里没有 engagement id');
    S.eid = eid;
    S.tab = 'overview';
    S.view = created;
    S.lastRendered = '';
    S.code = freshCode();
    connectStream();
    await api(`/api/engagements/${encodeURIComponent(eid)}/start`, { method: 'POST', body: {} });
    toast('已创建并启动', 'ok');
  } catch (e) {
    toast('新建运行失败：' + e.message, 'bad');
  }
  await afterAction();
}

async function sendChat(forcedText) {
  const text = String(forcedText !== undefined ? forcedText : (S.chatDraft || '')).trim();
  if (!text || S.sending || !S.eid) return;
  S.sending = true;
  S.chatDraft = '';
  if (S.tab !== 'chat') { setTab('chat'); renderTabs(); }
  renderPanel();
  try {
    const res = await api(`/api/engagements/${encodeURIComponent(S.eid)}/message`, {
      method: 'POST', body: { text },
    });
    if (res && res.view) S.view = res.view;
    toast((res && res.reply) ? ('指挥官：' + res.reply) : '已发送', 'ok');
  } catch (e) {
    toast('发送失败：' + e.message, 'bad');
    S.chatDraft = text;
  }
  S.sending = false;
  await refreshView();
  try { await loadTargets(); } catch (_) { /* 忽略 */ }
  renderAll();
}

/* ---------------- 渲染：外壳 ---------------- */

function renderAll() {
  const hasRun = !!(S.eid && S.view);
  $('#empty-state').hidden = hasRun;
  $('#workspace').hidden = !hasRun;
  renderTargets();
  renderRuns();
  if (!hasRun) return;
  S.lastRendered = JSON.stringify(S.view);
  renderStatusBar();
  renderTabs();
  renderPanel();
}

function renderTargets() {
  const host = $('#target-list');
  if (!S.targets.length) {
    host.innerHTML = '<div class="empty small">还没有目标，点右上角“新建目标”。</div>';
    return;
  }
  host.innerHTML = S.targets.map((t) => {
    const sum = t.artifactSummary || {};
    const sel = t.id === S.activeTargetId ? 'selected' : '';
    const title = [t.brand, t.model].filter(Boolean).join(' ');
    return `<button class="target-card ${sel}" data-target-id="${esc(t.id)}" type="button">
      <span class="target-title">${esc(title || '未命名目标')}</span>
      <span class="target-sub">${esc(t.version || '版本未填')} · ${(t.engagements || []).length} 次运行</span>
      <span class="target-meta">制品 ${esc(sum.files ?? 0)} 文件 · 源码 ${esc(sum.sourceFiles ?? 0)} · 情报 ${esc((sum.json ?? 0) + (sum.jsonl ?? 0))}</span>
    </button>`;
  }).join('');
}

function renderRuns() {
  const host = $('#run-list');
  const t = S.targets.find((x) => x.id === S.activeTargetId);
  const runs = (t && t.engagements) || [];
  if (!runs.length) {
    host.innerHTML = '<div class="empty small">这个目标还没有运行记录。</div>';
    return;
  }
  const cur = S.view && S.view.engagement;
  host.innerHTML = runs.map((r) => {
    const isCur = cur && cur.id === r.id;
    const st = isCur ? cur.status : r.status;
    const ph = isCur ? cur.phase : r.phase;
    return `<button class="run-card ${r.id === S.eid ? 'selected' : ''}" data-eid="${esc(r.id)}" type="button">
      <span class="pill ${statusCls(st)}">${esc(st || '')}</span>
      <span class="run-phase">${esc(phaseLabel(ph))}</span>
      <span class="run-time">${esc(fmtTime(r.createdAt))}</span>
    </button>`;
  }).join('');
}

function renderStatusBar() {
  const v = S.view;
  if (!v) return;
  const e = v.engagement || {};
  const pct = Math.round((Number(e.progress) || 0) * 100);
  const awaiting = !!e.awaitingManual;
  const btns = [];
  if (e.status === 'running') btns.push('<button class="btn small" data-act="pause" type="button">暂停</button>');
  else if (e.status === 'idle' || e.status === 'error') btns.push('<button class="btn small primary" data-act="start" type="button">开始</button>');
  else if (e.status === 'paused' && !awaiting) btns.push('<button class="btn small primary" data-act="resume" type="button">继续</button>');
  if (awaiting) btns.push('<button class="btn small primary" data-act="advance" type="button">推进到下一阶段</button>');
  if (e.status === 'paused' && e.phase === 'done') btns.push('<button class="btn small" data-act="report" type="button">重新生成报告</button>');

  // 「现在在干嘛」：在跑哪些工单 + 最近一条日志（轮询时随状态刷新）
  const running = (v.tasks || []).filter((t) => t.status === 'running');
  const logs = v.logs || [];
  const lastLog = logs.length ? logs[logs.length - 1] : null;
  let nowHtml;
  if (running.length) {
    const names = [];
    running.forEach((t) => {
      const k = t.kindLabel || t.kind || '';
      if (k && !names.includes(k)) names.push(k);
    });
    nowHtml = `<div class="status-now"><span class="now-dot"></span><b>正在执行 ${running.length} 项</b><span>${esc(names.slice(0, 4).join('、'))}${names.length > 4 ? ' 等' : ''}</span></div>`;
  } else if (e.status === 'running') {
    nowHtml = '<div class="status-now"><span class="now-dot"></span><b>正在调度</b><span>等待下一批工单…</span></div>';
  } else if (e.awaitingManual) {
    nowHtml = `<div class="status-now"><span class="now-dot idle"></span><b>等待人工推进</b><span>${esc(e.awaitingManual.gate || '')} 已通过，点右侧按钮继续</span></div>`;
  } else if (e.status === 'paused') {
    nowHtml = '<div class="status-now"><span class="now-dot idle"></span><b>已暂停</b></div>';
  } else if (e.status === 'done') {
    nowHtml = '<div class="status-now"><span class="now-dot done"></span><b>已完成</b></div>';
  } else {
    nowHtml = '';
  }
  if (lastLog && lastLog.text) {
    nowHtml += `<div class="status-lastlog">最近日志 ${esc(fmtTime(lastLog.at))} · ${esc(lastLog.text)}</div>`;
  }

  $('#status-bar').innerHTML = `
    <div class="status-main">
      <span class="pill ${statusCls(e.status)}">${esc(e.status || '')}</span>
      <span class="phase-name">${esc(phaseLabel(e.phase))}</span>
      <span class="pill muted">${esc(e.mode || 'auto')}</span>
      <span class="status-id">${esc(e.id || '')}</span>
      <span class="muted small">进度 ${pct}%</span>
    </div>
    <div class="status-actions">${btns.join('')}</div>
    ${nowHtml}
    <div class="progress"><div class="progress-bar" style="width:${pct}%"></div></div>`;
}

function renderTabs() {
  $('#tabs').innerHTML = TABS.map(([id, label]) => (
    `<button class="tab ${S.tab === id ? 'active' : ''}" data-tab="${id}" type="button">${label}</button>`
  )).join('');
}

function setTab(id) {
  if (!TABS.some(([tid]) => tid === id)) return;
  S.tab = id;
  try { history.replaceState(null, '', '#' + id); } catch (_) { /* 忽略 */ }
}

function renderPanel() {
  if (S.tab === 'prompts') {
    if (!S.prompts.loaded && !S.prompts.loading) {
      S.prompts.loading = true;
      loadPrompts().finally(() => {
        S.prompts.loading = false;
        if (S.tab === 'prompts') renderPanel();
      });
    }
    $('#panel').innerHTML = renderPrompts();
    return;
  }
  if (!S.view) return;
  const map = {
    overview: renderOverview, tasks: renderTasks, chains: renderChains, code: renderCode,
    audit: renderAudit, oversight: renderOversight, report: renderReport,
    chat: renderChat, logs: renderLogs,
  };
  const fn = map[S.tab] || renderOverview;
  const panel = $('#panel');
  panel.innerHTML = fn();
  if (S.tab === 'chat') {
    const cm = $('#chat-msgs');
    if (cm) cm.scrollTop = cm.scrollHeight;
  }
}

/* ---------------- 渲染：各个页签 ---------------- */

function renderOverview() {
  const v = S.view;
  const e = v.engagement || {};
  const m = e.metrics || {};
  const gates = v.gates || [];
  const scores = v.scores || {};
  const idx = Math.max(0, PHASES.findIndex((p) => p[0] === e.phase));
  const parts = [];

  if (e.awaitingManual) {
    parts.push(`<div class="banner warn">
      <div class="banner-title">等待人工推进</div>
      <div>关卡 ${esc(e.awaitingManual.gate || '')}（阶段 ${esc(phaseLabel(e.awaitingManual.phase || ''))}）已通过。当前为 manual 模式，需要你确认后才往下一阶段走。</div>
      <div><button class="btn small primary" data-act="advance" type="button">推进到下一阶段</button></div>
    </div>`);
  }
  if (e.blockedReason && !e.awaitingManual) {
    const llmPaused = e.blockedKind === 'llm';
    parts.push(`<div class="banner bad"><div class="banner-title">${llmPaused ? '模型接口不可用 · 流程已暂停' : '流程阻塞'}</div><div>${esc(e.blockedReason)}</div>${llmPaused ? '<div class="muted small">修复网络 / API Key / 余额后点击「继续」，会重新尝试连接并从断点恢复；已完成的结果不会重跑。</div>' : ''}</div>`);
  }
  if (e.forcedGates && e.forcedGates.length) {
    parts.push(`<div class="banner warn"><div class="banner-title">存在人工强制放行</div>
      <div>已放行关卡：${e.forcedGates.map((g) => `<b>${esc(g)}</b>`).join('、')}${e.forceReason ? ` · 理由：${esc(e.forceReason)}` : ''}</div></div>`);
  }
  const reopened = gates.filter((g) => g.status === 'reopened');
  if (reopened.length) {
    parts.push(`<div class="banner warn">
      <div class="banner-title">${reopened.map((g) => esc(g.id)).join('、')} 被重新打开（补证中）</div>
      <div>${reopened.map((g) => `<b>${esc(g.id)}</b> ${esc(g.name || '')}：${esc(g.note || '')}`).join('<br>')}</div>
      <div class="muted small">已经过去的关卡被后面的审计/补证打回重做，补完会自动恢复 pass，不是卡死。</div>
    </div>`);
  }
  const wa = v.workflowAudit || {};
  if (wa.violations && wa.violations.length) {
    parts.push(`<div class="banner warn"><div class="banner-title">流程自检有 ${wa.violations.length} 项告警</div>
      <div>${wa.violations.slice(0, 3).map((x) => `<span class="pill ${x.severity === 'high' ? 'bad' : 'warn'}">${esc(x.code || x.severity || '')}</span> ${esc(x.detail || '')}`).join('<br>')}</div>
      <div><button class="btn small ghost" data-goto-tab="oversight" type="button">去“监督”查看</button></div></div>`);
  }

  parts.push(`<div class="stepper">${PHASES.map((p, i) => (
    `<div class="step ${i < idx ? 'done' : ''} ${i === idx ? 'cur' : ''}">
      <span class="step-dot"></span><span>${p[1]}</span>
    </div>`
  )).join('')}</div>`);

  const intents = v.intents || [];
  if (intents.length) {
    parts.push(`<div class="filters">${intents.map((it) => (
      `<button class="btn small" data-intent="${esc(it.action)}" type="button">${esc(it.label || it.action)}</button>`
    )).join('')}</div>`);
  }

  const dist = {};
  (v.chains || []).forEach((c) => {
    const s = c.score;
    const has = !!(s && s.total !== undefined && s.total !== null);
    const g = has ? (s.grade || gradeOf(s.total) || '?') : 'unscored';
    dist[g] = (dist[g] || 0) + 1;
  });
  const distHtml = Object.keys(dist).length
    ? Object.entries(dist).map(([g, n]) => {
      const cls = (g === 'A' || g === 'B') ? 'ok' : (g === 'C' || g === 'D') ? 'warn' : g === 'E' ? 'bad' : 'muted';
      return `<span class="pill ${cls}">${esc(g)} × ${esc(n)}</span>`;
    }).join(' ')
    : '<span class="muted">暂无评分</span>';

  parts.push(`<div class="sec-title">关键指标</div>
  <div class="stat-grid">
    <div class="stat"><div class="stat-label">任务</div><div class="stat-value">${esc(m.tasksDone ?? 0)} / ${esc(m.tasksTotal ?? 0)}</div><div class="stat-sub">在办 ${esc(m.tasksOpen ?? 0)} · 失败 ${esc(m.tasksFailed ?? 0)}</div></div>
    <div class="stat"><div class="stat-label">候选链</div><div class="stat-value">${esc(m.chains ?? 0)}</div><div class="stat-sub">已验证 ${esc(m.chainsVerified ?? 0)} · 已否决 ${esc(m.chainsRejected ?? 0)}</div></div>
    <div class="stat" title="${esc((m.chainCoverage || {}).note || '')}"><div class="stat-label">链覆盖</div><div class="stat-value">${esc((m.chainCoverage || {}).analyzed ?? m.functionsAnalyzed ?? 0)} / ${esc((m.chainCoverage || {}).total ?? v.functionsTotal ?? 0)}</div><div class="stat-sub">源码汇点 ${esc((((m.chainCoverage || {}).source) || {}).analyzed ?? 0)}/${esc((((m.chainCoverage || {}).source) || {}).total ?? 0)} · 二进制调用者 ${esc((((m.chainCoverage || {}).binary) || {}).analyzed ?? 0)}/${esc((((m.chainCoverage || {}).binary) || {}).total ?? 0)} · libc ${esc((((m.chainCoverage || {}).libc) || {}).analyzed ?? 0)}/${esc((((m.chainCoverage || {}).libc) || {}).total ?? 0)}</div></div>
    <div class="stat"><div class="stat-label">平均分</div><div class="stat-value">${esc(scores.average ?? 0)}</div><div class="stat-sub">${distHtml}</div></div>
    <div class="stat"><div class="stat-label">情报</div><div class="stat-value">${esc(m.cves ?? 0)}</div><div class="stat-sub">CVE（KEV ${esc(m.kev ?? 0)}）</div></div>
    <div class="stat"><div class="stat-label">Token 消耗</div><div class="stat-value">${esc(fmtTok(m.tokens ?? 0))}</div><div class="stat-sub">入 ${esc(fmtTok(m.tokensIn ?? 0))} · 出 ${esc(fmtTok(m.tokensOut ?? 0))} · ${esc(fmtNum(m.turns ?? 0))} 次调用</div></div>
  </div>`);

  parts.push(`<div class="sec-title">关卡 G0–G6</div>
  <div class="gate-grid">${gates.map((g) => `
    <div class="gate ${esc(g.status || '')}">
      <div class="gate-top"><b>${esc(g.id || '')}</b><span class="pill ${gateCls(g.status)}">${esc(g.status || '')}</span></div>
      <div class="gate-name">${esc(g.name || '')}</div>
      <div class="gate-detail">${esc(g.detail || '')}</div>
      ${g.note ? `<div class="gate-note">${esc(g.note)}</div>` : ''}
      ${g.status === 'fail' ? `<button class="btn small ghost" data-force="${esc(g.id || '')}" type="button">强制放行…</button>` : ''}
    </div>`).join('')}</div>`);

  const goals = v.goals || [];
  if (goals.length) {
    if (!S.goalOpen) {
      S.goalOpen = new Set(goals.filter((g) => (g.status || '') !== 'missing').map((g) => g.id));
    }
    const allChains = v.chains || [];
    parts.push(`<div class="sec-title">九类目标覆盖 <span class="muted small">点开看该类命中的可疑点、形成位置与可信度</span>
      <button class="btn small ghost" data-goto-tab="report" type="button" style="margin-left:8px">查看完整报告</button></div>
    <div class="goal-list">${goals.map((g) => {
      const st = g.status || '';
      const stLabel = ({ covered: '已覆盖', candidate: '有候选', historical: '仅历史', missing: '未覆盖' })[st] || st;
      const stTip = ({ covered: '已有动态验证通过的链', candidate: '扫出了可疑链，但尚未动态验证', historical: '相关链只处于已修补/历史状态', missing: '本轮扫描未发现对应类型的可疑链' })[st] || '';
      const open = S.goalOpen && S.goalOpen.has(g.id);
      const related = allChains.filter((c) => (c.goals || []).includes('目标#' + g.id));
      let detail = '';
      if (open) {
        if (!related.length) {
          detail = `<div class="goal-empty">本轮没扫出属于这一类的可疑链：源码和二进制里没有对应的危险汇点命中，不是被过滤掉了。</div>`;
        } else {
          detail = related.map((c) => {
            const sc = c.score || {};
            const hasScore = sc.total !== undefined && sc.total !== null;
            const grade = hasScore ? (sc.grade || gradeOf(sc.total)) : '';
            const steps = c.steps || [];
            const sinkStep = [...steps].reverse().find((x) => (x.kind || '') === 'sink') || steps[steps.length - 1] || {};
            const ev = (c.evidence || []).map((e) => e.ref).filter(Boolean);
            const file = String(sinkStep.file || '');
            const lineNo = Number(sinkStep.line || 0);
            const isBin = file === 'lighttpd' || (!file.includes('/') && !file.includes('.') && ev.some((x) => /0x[0-9a-f]{3,}/i.test(x)));
            const locText = isBin ? (ev[0] || file || '—')
              : (file ? `${file}${lineNo ? ':' + lineNo : ''}` : (ev[0] || '—'));
            const locHtml = (!isBin && file && sinkStep.fn)
              ? `<button class="code-link" data-open-code data-file="${esc(file)}" data-name="${esc(sinkStep.fn)}" type="button">${esc(sinkStep.fn)}</button> <code>${esc(locText)}</code>`
              : `<code>${esc(locText)}</code>${sinkStep.fn ? ` <span class="muted">${esc(sinkStep.fn)}(...)</span>` : ''}`;
            const evHtml = ev.length ? `<div class="gc-ev">证据：${ev.slice(0, 3).map((x) => `<code>${esc(x)}</code>`).join(' ')}</div>` : '';
            const tr = c.trace || null;
            const trLabel = tr ? ({ triggerable: '可触发', not_triggerable: '不可触发', unknown: '证据不足' }[tr.verdict] || tr.verdict) : '';
            const trCls = tr ? (tr.verdict === 'triggerable' ? 'bad' : tr.verdict === 'not_triggerable' ? 'ok' : 'warn') : '';
            const trState = tr ? (tr.state || 'done') : '';
            const trRunning = trState === 'running';
            let trHtml = '';
            if (tr && trRunning) {
              trHtml = `<div class="gc-trace"><span class="pill warn">AI 溯源复核中…</span></div>`;
            } else if (tr && trState === 'error') {
              trHtml = `<div class="gc-trace"><span class="pill bad">AI 溯源失败</span>
                <span class="muted small">${esc(tr.error || '')}</span>
                ${tr.verdict ? `<span class="muted small">（上次判定：${esc(trLabel)}）</span>` : ''}</div>`;
            } else if (tr) {
              trHtml = `<div class="gc-trace">
                <span class="pill ${trCls}">LLM 可控性：${esc(trLabel)}</span>
                <span class="muted small">入口 ${esc(tr.entryKind || '—')} · 判定置信 ${esc(confLabel(tr.confidence))} · 引用证据${tr.evidenceVerified ? '已核对' : '待核'}</span>
                ${tr.summary ? `<div class="gc-trace-sum">${esc(tr.summary)}</div>` : ''}
                ${tr.inputSource ? `<div class="gc-trace-meta"><b>输入来源：</b>${esc(tr.inputSource)}</div>` : ''}
                ${tr.lengthCheck ? `<div class="gc-trace-meta"><b>长度检查：</b>${esc(tr.lengthCheck)}</div>` : ''}
              </div>`;
            }
            const trCtl = `<div class="gc-trace-ctl">
                <button class="btn small ghost" data-trace-chain="${esc(c.id || '')}" type="button" ${trRunning ? 'disabled' : ''}>${trRunning ? '溯源复核中…' : (tr && tr.verdict ? '重跑 AI 溯源' : 'AI 溯源复核')}</button>
              </div>`;
            return `<div class="goal-chain">
              <div class="gc-head">
                ${hasScore ? `<span class="score-badge grade-${esc(grade)}"><b>${esc(sc.total)}</b> 分 · ${esc(grade)}</span>` : '<span class="pill muted">未评分</span>'}
                <span class="gc-title">${esc(c.title || '')}</span>
                <span class="pill ${statusCls(c.status)}">${esc(c.statusLabel || c.status || '')}</span>
              </div>
              <div class="gc-meta">
                <span>位置 ${locHtml}</span>
                <span>可信度 <b>${esc(confLabel(c.confidence))}</b></span>
                <span>危害 <b>${esc((sc.impact && sc.impact.class) || '—')}</b></span>
                <span>验证 <b>${esc((sc.verification && sc.verification.stage) || '—')}</b></span>
              </div>
              ${evHtml}
              ${trHtml}
              ${trCtl}
              ${c.notes ? `<div class="gc-note">${esc(c.notes)}</div>` : ''}
            </div>`;
          }).join('');
        }
      }
      return `<div class="goal-row ${esc(st)}${open ? ' open' : ''}">
        <button class="goal-head" data-goal-toggle="${esc(g.id)}" type="button" title="${esc((g.covers || '') + (stTip ? '｜' + stTip : ''))}">
          <span class="goal-dot"></span>
          <span class="goal-text">${esc(g.id ?? '')}. ${esc(g.title || '')}</span>
          <span class="goal-covers">${esc(g.covers || '')}</span>
          <span class="goal-count">${esc(stLabel)}${g.chains ? ' · ' + esc(g.chains) + ' 条链' : ''}</span>
          <span class="goal-caret">${open ? '▾' : '▸'}</span>
        </button>
        ${open ? `<div class="goal-detail">${detail}</div>` : ''}
      </div>`;
    }).join('')}</div>`);
  }
  return parts.join('');
}

function renderTasks() {
  const v = S.view;
  const tasks = v.tasks || [];
  const statuses = ['all', ...Array.from(new Set(tasks.map((t) => t.status || 'unknown')))];
  if (!statuses.includes(S.taskFilter)) S.taskFilter = 'all';
  const q = (S.taskQuery || '').trim().toLowerCase();
  const filtered = tasks.filter((t) => {
    if (S.taskFilter !== 'all' && (t.status || 'unknown') !== S.taskFilter) return false;
    if (!q) return true;
    return [t.title, t.kind, t.kindLabel, t.summary, t.id].join(' ').toLowerCase().includes(q);
  });
  const chips = statuses.map((st) => (
    `<button class="chip ${S.taskFilter === st ? 'active' : ''}" data-task-filter="${esc(st)}" type="button">${st === 'all' ? '全部' : esc(st)}</button>`
  )).join('');
  const rows = filtered.map((t) => {
    const open = S.expanded.has(t.id);
    const row = `<tr class="task-row" data-task-id="${esc(t.id)}">
      <td><span class="pill ${statusCls(t.status)}">${esc(t.status || '')}</span></td>
      <td><span class="mono muted">${esc(t.kindLabel || t.kind || '')}</span></td>
      <td><div class="task-title">${esc(t.title || '')}</div>${t.summary ? `<div class="task-summary">${esc(t.summary)}</div>` : ''}</td>
      <td class="muted small">${esc(t.priority ?? '')}</td>
    </tr>`;
    if (!open) return row;
    const detail = `<tr class="detail-row"><td colspan="4">${esc(t.brief || '（无简述）')}\n\nID：${esc(t.id || '')}\n创建：${esc(fmtTime(t.createdAt))}${t.startedAt ? '  开始：' + esc(fmtTime(t.startedAt)) : ''}${t.endedAt ? '  结束：' + esc(fmtTime(t.endedAt)) : ''}\n键：${esc(t.dedupKey || '—')}</td></tr>`;
    return row + detail;
  }).join('');
  return `<div class="filters">${chips}
      <input class="input" id="task-search" placeholder="搜索标题 / 类型 / 摘要…" value="${esc(S.taskQuery)}" autocomplete="off">
    </div>
    <div class="muted small" style="margin-bottom:8px">显示 ${filtered.length} / ${v.tasksTotal ?? tasks.length} 个任务</div>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>状态</th><th>类型</th><th>工单</th><th>优先级</th></tr></thead>
      <tbody>${rows || '<tr><td colspan="4" class="muted">没有匹配的任务</td></tr>'}</tbody>
    </table></div>`;
}

function renderChains() {
  const chains = S.view.chains || [];
  if (!chains.length) {
    return '<div class="empty"><div class="empty-title">还没有候选链</div><div class="empty-sub">分析阶段产出后，链会出现在这里。</div></div>';
  }
  return `<div class="muted small" style="margin-bottom:10px">共 ${chains.length} 条</div>` + chains.map((c) => {
    const sc = c.score || null;
    const hasScore = !!(sc && sc.total !== undefined && sc.total !== null);
    const grade = hasScore ? (sc.grade || gradeOf(sc.total)) : '';
    const caps = (sc && sc.caps) || [];
    const steps = (c.steps || []).map((s) => (
      `<li><span class="step-kind">${esc(s.kind || '')}</span>${(s.fn && s.file)
        ? `<button class="code-link" data-open-code data-file="${esc(s.file)}" data-name="${esc(s.fn)}" type="button">${esc(s.fn)}</button>`
        : `<code>${esc(s.fn || '')}</code>`} <span class="muted">${esc(s.file || '')}${s.line ? ':' + esc(s.line) : ''}</span>${s.note ? `<div class="step-note">${esc(s.note)}</div>` : ''}</li>`
    )).join('');
    const ev = (c.evidence || []).map((e) => (
      `<span>${esc(e.kind || '')} · ${esc(e.ref || '')}${e.quote ? ' · ' + esc(e.quote) : ''}</span>`
    )).join('');
    const capsHtml = caps.length
      ? `<div class="caps">${caps.map((x) => `<span class="cap">${esc(x)}</span>`).join('')}</div>` : '';
    const scHtml = hasScore
      ? `<span class="score-badge grade-${esc(grade)}"><b>${esc(sc.total)}</b> 分 · ${esc(grade)}</span>`
      : '<span class="pill muted">未评分</span>';
    return `<div class="chain">
      <div class="chain-head">
        <div class="chain-title">${esc(c.title || '（未命名链）')}</div>
        ${scHtml}
        <span class="pill ${statusCls(c.status)}">${esc(c.statusLabel || c.status || '')}</span>
      </div>
      <div class="chain-meta">
        <span>入口 <b>${esc(c.entryPoint || '—')}</b></span>
        <span>汇点 <b>${esc(c.sink || '—')}</b></span>
        <span>分析 <b>${esc(c.analysisBy || '—')}</b></span>
        <span>可信度 <b>${esc(confLabel(c.confidence))}</b></span>
      </div>
      ${hasScore ? `<div class="chain-meta">
        <span>危害 <b>${esc((sc.impact && sc.impact.class) || '—')}</b></span>
        <span>验证 <b>${esc((sc.verification && sc.verification.stage) || '—')}</b></span>
      </div>` : ''}
      ${capsHtml}
      ${steps ? `<ul class="steps">${steps}</ul>` : '<div class="muted small">没有步骤</div>'}
      ${ev ? `<div class="ev">${ev}</div>` : ''}
      ${c.notes ? `<div class="chain-notes">${esc(c.notes)}</div>` : ''}
    </div>`;
  }).join('');
}

/* ---------------- 代码浏览器 ---------------- */

async function loadCodeFiles() {
  const c = S.code;
  const eid = S.eid;
  c.loading = true;
  c.error = '';
  try {
    const d = await api(`/api/engagements/${encodeURIComponent(eid)}/files?limit=500`);
    if (eid !== S.eid) return;
    c.files = d.files || [];
    c.fileTotal = d.total || c.files.length;
    c.loaded = true;
  } catch (e) {
    if (eid !== S.eid) return;
    c.error = e.message;
    c.loaded = true;
  }
  c.loading = false;
}

async function loadCodeFunctions() {
  const c = S.code;
  const eid = S.eid;
  const q = new URLSearchParams();
  q.set('limit', '300');
  const term = (c.fnQuery || '').trim();
  if (term) q.set('q', term);
  else if (c.file) q.set('file', c.file);
  try {
    const d = await api(`/api/engagements/${encodeURIComponent(eid)}/functions?${q.toString()}`);
    if (eid !== S.eid) return;
    c.funcs = d.functions || [];
    c.fnTotal = d.total || c.funcs.length;
    c.fnLoaded = true;
  } catch (e) {
    if (eid !== S.eid) return;
    c.funcs = [];
    c.fnTotal = 0;
    c.error = e.message;
  }
}

async function ensureCodeLoaded() {
  const c = S.code;
  const eid = S.eid;
  if (c.loaded || c.loading) return;
  await loadCodeFiles();
  if (eid !== S.eid) return;
  await loadCodeFunctions();
  if (eid !== S.eid) return;
  if (!c.name && !c.raw && c.funcs.length && !c.fnQuery) {
    await openCodeFunction(c.funcs[0].file, c.funcs[0].name, { silent: true });
  }
}

async function loadRawFile(path) {
  const c = S.code;
  const eid = S.eid;
  c.raw = { path, loading: true, content: '', error: '' };
  c.code = null;
  c.name = '';
  c.tree = null;
  c.treeOpen = false;
  try {
    const d = await api(`/api/engagements/${encodeURIComponent(eid)}/file?path=${encodeURIComponent(path)}`);
    if (eid !== S.eid) return;
    if (d.ok === false) c.raw = { path, loading: false, content: '', error: d.error || '读取失败' };
    else c.raw = { path, loading: false, content: d.content || '', error: '' };
  } catch (e) {
    if (eid !== S.eid) return;
    c.raw = { path, loading: false, content: '', error: e.message };
  }
}

async function openCodeFunction(file, name, opts = {}) {
  const c = S.code;
  const eid = S.eid;
  c.file = file;
  c.name = name;
  c.raw = null;
  c.tree = null;
  c.treeOpen = false;
  c.treeBusy = false;
  c.code = null;
  c.error = '';
  try {
    const d = await api(`/api/engagements/${encodeURIComponent(eid)}/code?file=${encodeURIComponent(file)}&name=${encodeURIComponent(name)}`);
    if (eid !== S.eid) return;
    c.code = d;
    if (d && d.ok === false) c.error = '没有找到函数体（可能没有源码，或函数不在制品目录中）';
  } catch (e) {
    if (eid !== S.eid) return;
    c.error = e.message;
  }
  // 跨文件跳转进来时，函数列表可能不包含当前文件：切回该文件的函数列表
  const inList = c.funcs.some((f) => f.file === file && f.name === name);
  if (!inList && !c.fnQuery && c.file) {
    await loadCodeFunctions();
  }
  if (!opts.silent) renderPanel();
}

async function openCodeFile(path, kind) {
  const c = S.code;
  c.fnQuery = '';
  if (kind === 'source') {
    c.file = path;
    c.name = '';
    c.code = null;
    c.raw = null;
    c.tree = null;
    c.treeOpen = false;
    await loadCodeFunctions();
    if (c.funcs.length) {
      await openCodeFunction(c.funcs[0].file, c.funcs[0].name, { silent: true });
    } else {
      await loadRawFile(path);
    }
  } else {
    await loadRawFile(path);
  }
  renderPanel();
}

async function toggleCodeTree() {
  const c = S.code;
  if (!c.file || !c.name) return;
  if (c.treeOpen) {
    c.treeOpen = false;
    renderPanel();
    return;
  }
  c.treeOpen = true;
  if (c.tree) { renderPanel(); return; }
  c.treeBusy = true;
  renderPanel();
  const eid = S.eid;
  try {
    const d = await api(`/api/engagements/${encodeURIComponent(eid)}/tree?file=${encodeURIComponent(c.file)}&name=${encodeURIComponent(c.name)}&depth=3`);
    if (eid !== S.eid) return;
    c.tree = d;
  } catch (e) {
    if (eid !== S.eid) return;
    c.tree = { nodes: [], edges: [], error: e.message };
  }
  c.treeBusy = false;
  renderPanel();
}

function renderCodeFiles(c) {
  const kind = c.fileKind || 'all';
  const kinds = ['all', ...Array.from(new Set(c.files.map((f) => f.kind || 'other')))];
  const kindLabel = (k) => ({ all: '全部', source: '源码', other: '其它' }[k] || k);
  const q = (c.fileQ || '').trim().toLowerCase();
  const files = c.files.filter((f) => {
    if (kind !== 'all' && (f.kind || 'other') !== kind) return false;
    if (q && !String(f.path || '').toLowerCase().includes(q)) return false;
    return true;
  });
  const chips = kinds.map((k) => (
    `<button class="chip ${kind === k ? 'active' : ''}" data-file-kind="${esc(k)}" type="button">${esc(kindLabel(k))}</button>`
  )).join('');
  const items = files.map((f) => {
    const sel = f.path === c.file || (c.raw && c.raw.path === f.path);
    return `<button class="file-item ${sel ? 'selected' : ''}" data-code-file="${esc(f.path)}" data-file-kind-of="${esc(f.kind || 'other')}" type="button">
      <span class="file-path">${esc(f.path)}</span>
      <span class="file-meta">${esc(kindLabel(f.kind || 'other'))} · ${esc(fmtSize(f.size))}</span>
    </button>`;
  }).join('');
  return `<div class="code-files">
    <div class="code-files-head">
      <span class="sec-title" style="margin:0">制品文件 ${files.length}/${c.fileTotal || c.files.length}</span>
    </div>
    <div class="filters" style="margin-bottom:6px">${chips}</div>
    <input class="input small-input" id="code-file-q" placeholder="过滤文件路径…" value="${esc(c.fileQ)}" autocomplete="off">
    <div class="file-list">${items || '<div class="muted small" style="padding:8px">没有匹配的文件</div>'}</div>
  </div>`;
}

function renderCodeFuncList(c) {
  const rows = c.funcs.map((f) => {
    const sel = f.file === c.file && f.name === c.name;
    const st = f.status === 'analyzed' ? 'ok' : 'muted';
    return `<button class="fn-item ${sel ? 'selected' : ''}" data-open-fn data-file="${esc(f.file)}" data-name="${esc(f.name)}" type="button">
      <span class="fn-name">${esc(f.name)}</span>
      <span class="pill ${st}">${esc(f.status || '')}</span>
      <span class="fn-file muted">${esc(f.file || '')}</span>
      ${f.note ? `<span class="fn-note muted">${esc(f.note)}</span>` : ''}
    </button>`;
  }).join('');
  return `<div class="fn-box">
    <div class="filters" style="margin-bottom:6px">
      <input class="input" id="code-fn-q" placeholder="搜索函数名 / 备注（跨文件）…" value="${esc(c.fnQuery)}" autocomplete="off">
      <span class="muted small">${c.fnTotal} 个函数${c.fnTotal > c.funcs.length ? '（显示前 ' + c.funcs.length + '）' : ''}</span>
    </div>
    <div class="fn-list">${rows || '<div class="muted small" style="padding:8px">没有匹配的函数（可切换文件或清空搜索）</div>'}</div>
  </div>`;
}

function renderCodeTree(c) {
  if (!c.treeOpen) return '';
  if (c.treeBusy) return '<div class="tree-box muted small">加载调用树…</div>';
  const tree = c.tree || {};
  if (tree.error) return `<div class="tree-box bad small">调用树加载失败：${esc(tree.error)}</div>`;
  const nodes = tree.nodes || [];
  const edges = tree.edges || [];
  if (!nodes.length) {
    return `<div class="tree-box"><div class="muted small">没有调用关系台账（xrefs），所以调用树为空；在制品里补 xrefs 台账后这里会出现调用链。</div></div>`;
  }
  const byId = new Map(nodes.map((n) => [n.id, n]));
  const children = new Map();
  edges.forEach((e) => {
    if (!children.has(e.from)) children.set(e.from, []);
    children.get(e.from).push(e.to);
  });
  let root = nodes.find((n) => n.file === c.file && n.name === c.name)
    || nodes.find((n) => n.name === c.name)
    || nodes[0];
  const startId = root ? root.id : `${c.file}::${c.name}`;
  const visited = new Set();
  const walk = (id, depth) => {
    if (visited.has(id)) return '';
    visited.add(id);
    const n = byId.get(id) || { name: id, file: '' };
    const kids = children.get(id) || [];
    const head = `<div class="tree-node" style="padding-left:${depth * 18}px">
        <span class="tree-branch">${depth ? '└ ' : ''}</span>
        <button class="code-link" data-open-fn data-file="${esc(n.file || '')}" data-name="${esc(n.name || '')}" type="button">${esc(n.name || '')}</button>
        <span class="muted small">${esc(n.file || '')}</span>
      </div>`;
    return head + kids.map((k) => walk(k, depth + 1)).join('');
  };
  const html = walk(startId, 0);
  const rest = nodes.length - visited.size;
  return `<div class="tree-box">
    <div class="tree-head">调用树（深度 ${esc(tree.depth ?? 3)} · ${nodes.length} 节点 / ${edges.length} 边）</div>
    ${html}
    ${rest > 0 ? `<div class="muted small">另有 ${rest} 个节点未展开（换根节点或减小深度）</div>` : ''}
  </div>`;
}

function renderCodeViewer(c) {
  if (c.error) return `<div class="code-viewer"><div class="banner bad">${esc(c.error)}</div></div>`;
  if (c.raw) {
    if (c.raw.loading) return '<div class="code-viewer"><div class="muted small">读取文件…</div></div>';
    if (c.raw.error) return `<div class="code-viewer"><div class="banner bad">${esc(c.raw.error)}</div></div>`;
    const lines = String(c.raw.content || '').split(/\r?\n/);
    const body = lines.map((ln, i) => `<div class="code-line"><span class="ln">${i + 1}</span><span class="lc">${esc(ln)}</span></div>`).join('');
    return `<div class="code-viewer">
      <div class="code-head"><span class="mono">${esc(c.raw.path)}</span><span class="muted small">${lines.length} 行</span></div>
      <pre class="code-pre">${body}</pre>
    </div>`;
  }
  if (!c.code) return '<div class="code-viewer"><div class="muted small">从左侧选文件、或从上方选函数，这里显示源码。</div></div>';
  const lines = c.code.lines || [];
  const start = Number(c.code.startLine) || 1;
  const body = lines.map((ln, i) => `<div class="code-line"><span class="ln">${start + i}</span><span class="lc">${esc(ln)}</span></div>`).join('');
  const range = c.code.endLine && c.code.endLine >= start ? `${start}–${c.code.endLine}` : String(start);
  return `<div class="code-viewer">
    <div class="code-head">
      <span class="mono">${esc(c.file)}</span>
      <span class="pill info">${esc(c.name || '')}</span>
      <span class="muted small">行 ${esc(range)}</span>
      <span class="code-actions">
        <button class="btn small" data-code-tree type="button">${c.treeOpen ? '收起调用树' : '查看调用树'}</button>
      </span>
    </div>
    <pre class="code-pre">${body}</pre>
    ${renderCodeTree(c)}
  </div>`;
}

function renderCode() {
  const c = S.code;
  if (!c.loaded && !c.loading) {
    ensureCodeLoaded().then(() => renderPanel());
    return '<div class="muted small">加载代码索引…</div>';
  }
  if (c.loading && !c.loaded) return '<div class="muted small">加载代码索引…</div>';
  if (c.error && !c.files.length) {
    return `<div class="banner bad"><div class="banner-title">代码加载失败</div><div>${esc(c.error)}</div></div>`;
  }
  if (!c.files.length) {
    return '<div class="empty"><div class="empty-title">没有可浏览的制品文件</div><div class="empty-sub">目标的制品目录为空或不存在；配置制品目录后重新创建目标。</div></div>';
  }
  return `<div class="code-layout">
    ${renderCodeFiles(c)}
    <div class="code-main">
      ${renderCodeFuncList(c)}
      ${renderCodeViewer(c)}
    </div>
  </div>`;
}

/* ---------------- 监督 ---------------- */

function ratioBar(label, ratio, extra = '') {
  const pct = Math.max(0, Math.min(100, Math.round((Number(ratio) || 0) * 100)));
  return `<div class="ratio-row">
    <div class="ratio-head"><span>${esc(label)}</span><span class="muted small">${pct}%${extra ? ' · ' + esc(extra) : ''}</span></div>
    <div class="ratio-bar"><div class="ratio-fill" style="width:${pct}%"></div></div>
  </div>`;
}

function renderOversight() {
  const v = S.view;
  const wa = v.workflowAudit || {};
  const cs = v.coverageSupervisor || {};
  const oversight = (v.oversight || []).slice().reverse();
  const coverage = v.coverage || [];
  const parts = [];

  const violations = wa.violations || [];
  parts.push(`<div class="sec-title">流程自检 (workflowAudit)</div>
    <div class="banner ${wa.ok ? '' : 'warn'}">
      <div class="banner-title">${wa.ok ? '自检通过' : '自检发现 ' + violations.length + ' 条告警'}</div>
      ${violations.length ? violations.map((x) => (
        `<div class="violation"><span class="pill ${x.severity === 'high' ? 'bad' : 'warn'}">${esc(x.severity || 'warn')}</span>
          <span class="mono">${esc(x.code || '')}</span> <span class="muted">${esc(x.detail || '')}</span></div>`
      )).join('') : '<div class="muted small">没有发现流程规则违背。</div>'}
      <div class="muted small">统计：任务 ${esc((wa.counts || {}).tasks ?? 0)} · 在办 ${esc((wa.counts || {}).open ?? 0)} · 链 ${esc((wa.counts || {}).chains ?? 0)} · 函数 ${esc((wa.counts || {}).functions ?? 0)}</div>
    </div>`);

  const cc = v.chainCoverage || {};
  parts.push(`<div class="sec-title">覆盖率监督 (coverageSupervisor)</div>
    <div class="panel-card">
      <div class="ratio-head"><span class="pill ${cs.verdict === 'ok' ? 'ok' : 'warn'}">${esc(cs.verdict || '')}</span><span class="muted small">${esc(cs.note || '')}</span></div>
      ${cc.total ? ratioBar('链覆盖（台账合计）', cc.ratio ?? 0, `${cc.analyzed ?? 0}/${cc.total ?? 0}`) : ''}
      ${cc.source ? ratioBar('源码汇点', cc.source.ratio ?? 0, `${cc.source.analyzed ?? 0}/${cc.source.total ?? 0}`) : ''}
      ${cc.binary ? ratioBar('二进制调用者', cc.binary.ratio ?? 0, `${cc.binary.analyzed ?? 0}/${cc.binary.total ?? 0}`) : ''}
      ${cc.libc ? ratioBar('libc 导入', cc.libc.ratio ?? 0, `${cc.libc.analyzed ?? 0}/${cc.libc.total ?? 0}`) : ''}
      ${ratioBar('传播链完整率', cs.taintRatio ?? 0, `${cs.taintComplete ?? 0}/${cs.taintTotal ?? 0}`)}
      ${(cs.uncovered && cs.uncovered.length) ? `<div class="muted small" style="margin-top:6px">未分析函数：${cs.uncovered.slice(0, 15).map((n) => `<span class="mono">${esc(n)}</span>`).join('、')}</div>` : ''}
      ${cc.note ? `<div class="muted small" style="margin-top:6px">${esc(cc.note)}</div>` : ''}
    </div>`);

  parts.push(`<div class="sec-title">逐文件覆盖</div>
    <div class="panel-card">${coverage.length ? coverage.map((r) => (
      ratioBar(r.file, r.ratio ?? 0, `${r.analyzed ?? 0}/${r.total ?? 0}`)
    )).join('') : '<div class="muted small">还没有函数台账覆盖数据。</div>'}</div>`);

  parts.push(`<div class="sec-title">监督报告 (${oversight.length})</div>
    ${oversight.length ? oversight.map((o) => (
      `<div class="audit">
        <div class="audit-head">
          <span class="pill ${o.verdict === 'ok' ? 'ok' : 'warn'}">${esc(o.verdict || '')}</span>
          <span class="pill info">${esc(phaseLabel(o.phase || ''))}</span>
          <span class="muted small">失败任务 ${esc(o.failedTasks ?? 0)} · 阻塞任务 ${esc(o.blockedTasks ?? 0)} · ${esc(fmtTime(o.at))}</span>
        </div>
        ${o.notes ? `<div class="audit-notes">${esc(o.notes)}</div>` : ''}
      </div>`
    )).join('') : '<div class="muted small">暂无监督报告。</div>'}`);

  return parts.join('');
}

function renderAudit() {
  const audits = S.view.audits || [];
  const findings = S.view.findings || [];
  const aHtml = audits.length ? audits.map((a) => {
    const rubric = a.rubric && typeof a.rubric === 'object'
      ? Object.entries(a.rubric).map(([k, val]) => `<span class="rubric-item"><span class="muted">${esc(k)}</span> <b>${esc(val)}</b></span>`).join('')
      : '';
    const samples = Array.isArray(a.samples) ? a.samples : [];
    const sampleHtml = samples.length ? `<details class="audit-detail"><summary>抽样 ${samples.length} 条</summary>
      <div class="table-wrap" style="margin-top:6px"><table class="table">
        <thead><tr><th>对象</th><th>期望</th><th>实际</th><th>一致</th></tr></thead>
        <tbody>${samples.slice(0, 12).map((s) => `<tr>
          <td class="mono">${esc(s.ref || '')}</td>
          <td>${esc(s.expected || '')}</td>
          <td>${esc(s.observed || '')}</td>
          <td>${s.match === true ? '<span class="pill ok">一致</span>' : s.match === false ? '<span class="pill bad">不一致</span>' : '<span class="pill muted">离线</span>'}</td>
        </tr>`).join('')}</tbody>
      </table></div></details>` : '';
    return `<div class="audit">
      <div class="audit-head">
        <span class="pill info">${esc(a.scope || '')}</span>
        <span class="pill ${verdictCls(a.verdict)}">${esc(a.verdict || '—')}</span>
        <span class="audit-subject">${esc(a.subject || '')}</span>
        <span class="muted small">${esc(a.score ?? '')} 分 · ${esc(a.auditor || '')} · ${esc(fmtTime(a.createdAt))}</span>
      </div>
      ${rubric ? `<div class="rubric">${rubric}</div>` : ''}
      ${a.notes ? `<div class="audit-notes">${esc(a.notes)}</div>` : ''}
      ${sampleHtml}
    </div>`;
  }).join('') : '<div class="muted small">暂无审计记录</div>';

  const fHtml = findings.length ? findings.map((f) => (
    `<div class="finding sev-${esc(f.severity || 'info')}">
      <div class="finding-head">
        <span class="pill ${sevCls(f.severity)}">${esc(f.severity || 'info')}</span>
        <span class="mono muted">${esc(f.kind || '')}</span>
        <span class="finding-title">${esc(f.title || '')}</span>
      </div>
      ${f.detail ? `<div class="finding-detail">${esc(f.detail)}</div>` : ''}
      ${(f.refs && f.refs.length) ? `<div class="refs">${f.refs.map((r) => `<span>${esc(typeof r === 'string' ? r : JSON.stringify(r))}</span>`).join('')}</div>` : ''}
    </div>`
  )).join('') : '<div class="muted small">暂无发现</div>';

  return `<div class="sec-title">审计（${audits.length}）</div>${aHtml}
    <div class="sec-title">发现（${findings.length} / ${S.view.findingsTotal ?? findings.length}）</div>${fHtml}`;
}

function renderReport() {
  const r = S.view.report || {};
  const eid = encodeURIComponent(S.eid || '');
  if (!r.available) {
    return `<div class="banner warn">
      <div class="banner-title">报告还没生成</div>
      <div>流程走到 reporting 阶段并完成“成文”工单后，这里会出现完整报告；也可以手动触发。</div>
      <div><button class="btn small primary" data-act="report" type="button">生成报告</button></div>
    </div>`;
  }
  const htmlUrl = `/api/engagements/${eid}/report.html`;
  const mdUrl = `/api/engagements/${eid}/report.md`;
  const stamp = encodeURIComponent(r.generatedAt || S.eid || '');
  return `<div class="report-bar">
      <a class="btn small primary" href="${htmlUrl}" target="_blank" rel="noopener">新窗口打开 HTML</a>
      <a class="btn small" href="${mdUrl}" target="_blank" rel="noopener">Markdown</a>
      <button class="btn small" data-act="report" type="button">重新生成</button>
      <span class="report-meta">生成时间：${esc(fmtTime(r.generatedAt))}</span>
    </div>
    <iframe class="report-frame" id="report-frame" title="报告预览" src="${htmlUrl}?t=${stamp}"></iframe>`;
}

function renderChat() {
  const msgs = (S.view.messages || []).map((m) => (
    `<div class="msg ${m.role === 'user' ? 'user' : 'assistant'}">
      <div class="msg-meta">${m.role === 'user' ? '我' : esc(m.agentName || '指挥官')} · ${esc(fmtTime(m.at))}</div>${esc(m.text || '')}
    </div>`
  )).join('');
  const quick = ['看一下进度', '暂停', '继续', '推进', '补漏', '生成报告'];
  return `<div class="chat-box">
    <div class="chat-msgs" id="chat-msgs">${msgs || '<div class="muted small">还没有对话。发一句话试试，比如“看一下进度”。</div>'}</div>
    <div class="chat-quick">${quick.map((t) => `<button class="chip" data-quick="${esc(t)}" type="button">${esc(t)}</button>`).join('')}</div>
    <div class="chat-input-row">
      <input class="chat-input" id="chat-input" placeholder="给指挥官发一句话…（离线时走关键词规则，接真模型后走 LLM）" value="${esc(S.chatDraft)}" autocomplete="off">
      <button class="btn primary" id="chat-send" type="button" ${S.sending ? 'disabled' : ''}>${S.sending ? '发送中…' : '发送'}</button>
    </div>
  </div>`;
}

/* ---------- 提示词记录：发给模型的 system / user 原文（环形日志，上限条数自动裁剪） ---------- */
const PROMPT_SOURCE_LABEL = { task: '分析工单', chat: '指挥官对话', intake: '录入抽取' };

async function loadPrompts() {
  try {
    const data = await api('/api/prompts');
    S.prompts.items = Array.isArray(data.items) ? data.items : [];
    S.prompts.total = Number(data.total) || S.prompts.items.length;
    S.prompts.limit = Number(data.limit) || 100;
    S.prompts.err = '';
  } catch (e) {
    S.prompts.err = e.message;
  }
  S.prompts.loaded = true;
}

function promptDetailHtml(d) {
  return `<div class="prompt-sec"><div class="prompt-sec-head">System 提示词 <span class="muted small">${esc(d.systemChars)} 字符</span></div><pre class="prompt-pre">${esc(d.system || '')}</pre></div>
    <div class="prompt-sec"><div class="prompt-sec-head">User 提示词 <span class="muted small">${esc(d.userChars)} 字符</span></div><pre class="prompt-pre">${esc(d.user || '')}</pre></div>`;
}

async function loadPromptDetail(id) {
  const key = String(id);
  if (!S.prompts.detail[key]) {
    try {
      S.prompts.detail[key] = await api(`/api/prompts/${encodeURIComponent(key)}`);
    } catch (e) {
      toast('加载提示词失败：' + e.message, 'bad');
      return;
    }
  }
  let host = document.querySelector(`[data-prompt-body="${key}"]`);
  if (!host) {
    // 列表可能刚被轮询重画过；重画一次面板再找
    renderPanel();
    host = document.querySelector(`[data-prompt-body="${key}"]`);
  }
  if (host) host.innerHTML = promptDetailHtml(S.prompts.detail[key]);
}

function renderPrompts() {
  const p = S.prompts;
  const head = `<div class="prompt-head">
    <div class="muted small">发给模型的提示词记录：共 <b>${esc(p.total)}</b> 条 / 上限 <b>${esc(p.limit)}</b> 条，超过上限后自动删除最旧的。每次真实调用（分析工单 / 对话 / 录入抽取）记一条，点开看 system 与 user 全文。</div>
    <div class="prompt-actions">
      <button class="btn small" data-prompt-refresh type="button">刷新</button>
      <button class="btn small ghost" data-prompt-clear type="button">清空</button>
    </div>
  </div>`;
  if (p.err) return head + `<div class="banner bad">加载失败：${esc(p.err)}</div>`;
  if (!p.items.length) {
    return head + '<div class="empty small">还没有提示词记录。用真实模型（非 mock 模式）发起一次调用后，这里就会出现记录。</div>';
  }
  const list = p.items.map((it) => {
    const key = String(it.id);
    const opened = p.open.has(key);
    const detail = p.detail[key];
    const body = detail
      ? `<div class="prompt-body" data-prompt-body="${esc(key)}">${promptDetailHtml(detail)}</div>`
      : `<div class="prompt-body" data-prompt-body="${esc(key)}"><div class="muted small">展开后加载全文…</div></div>`;
    const who = it.source === 'task'
      ? `${it.kind || 'task'}${it.role ? ' · ' + it.role : ''}`
      : `${PROMPT_SOURCE_LABEL[it.source] || it.source || ''}${it.role ? ' · ' + it.role : ''}`;
    return `<details class="prompt-item" data-prompt-detail="${esc(key)}" ${opened ? 'open' : ''}>
      <summary>
        <span class="prompt-time">${esc(fmtTime(it.ts))}</span>
        <span class="pill info">${esc(who)}</span>
        ${it.model ? `<span class="pill muted">${esc(it.model)}</span>` : ''}
        ${Number(it.attempt) > 1 ? `<span class="pill warn">第 ${esc(it.attempt)} 次</span>` : ''}
        <span class="muted small">system ${esc(it.systemChars)} / user ${esc(it.userChars)} 字符</span>
        ${it.eid ? `<span class="muted small">${esc(String(it.eid).slice(0, 14))}${it.taskId ? ' · ' + esc(String(it.taskId).slice(0, 14)) : ''}</span>` : ''}
      </summary>
      ${body}
    </details>`;
  }).join('');
  return head + `<div class="prompt-list">${list}</div>`;
}

function renderLogs() {
  const logs = (S.view.logs || []).slice().reverse();
  if (!logs.length) return '<div class="muted small">暂无日志</div>';
  return `<div class="log-list">${logs.map((l) => (
    `<div class="log ${esc(l.level || 'info')}">
      <span class="log-time">${esc(fmtTime(l.at))}</span>
      <span class="log-src">${esc(l.source || 'engine')}</span>
      <span class="log-text">${esc(l.text || '')}</span>
    </div>`
  )).join('')}</div>`;
}

/* ---------------- 事件 ---------------- */

async function onActClick(ev) {
  const btn = ev.target.closest('[data-act]');
  if (!btn) return;
  const act = btn.dataset.act;
  if (act === 'start' || act === 'pause' || act === 'resume') await callEndpoint(act);
  else if (act === 'advance') await callCommand('phase.advance');
  else if (act === 'report') await callCommand('report.build');
}

async function onPanelClick(ev) {
  const traceBtn = ev.target.closest('[data-trace-chain]');
  if (traceBtn) {
    const cid = traceBtn.dataset.traceChain;
    if (!cid || traceBtn.disabled) return;
    traceBtn.disabled = true;
    try {
      await api(`/api/engagements/${encodeURIComponent(S.eid)}/chains/${encodeURIComponent(cid)}/controllability`,
        { method: 'POST', body: {} });
      toast('已开始 AI 溯源复核');
      await refreshView();
    } catch (e) {
      traceBtn.disabled = false;
      toast('溯源触发失败：' + e.message, 'bad');
    }
    return;
  }
  const goalToggle = ev.target.closest('[data-goal-toggle]');
  if (goalToggle) {
    if (!S.goalOpen) S.goalOpen = new Set();
    const gid = Number(goalToggle.dataset.goalToggle);
    if (S.goalOpen.has(gid)) S.goalOpen.delete(gid); else S.goalOpen.add(gid);
    renderPanel();
    return;
  }
  // 总览/报告里的操作按钮（推进到下一阶段、生成报告、开始/暂停/继续等）走同一套处理
  if (ev.target.closest('[data-act]')) {
    await onActClick(ev);
    return;
  }
  if (ev.target.closest('[data-prompt-refresh]')) {
    await loadPrompts();
    renderPanel();
    return;
  }
  if (ev.target.closest('[data-prompt-clear]')) {
    if (!window.confirm('确认清空全部提示词记录？')) return;
    try {
      await api('/api/prompts/clear', { method: 'POST', body: {} });
    } catch (e) {
      toast('清空失败：' + e.message, 'bad');
      return;
    }
    S.prompts.detail = {};
    S.prompts.open = new Set();
    await loadPrompts();
    renderPanel();
    return;
  }
  const goto = ev.target.closest('[data-goto-tab]');
  if (goto) {
    setTab(goto.dataset.gotoTab);
    renderTabs();
    renderPanel();
    return;
  }
  const openCode = ev.target.closest('[data-open-code]');
  if (openCode) {
    setTab('code');
    renderTabs();
    await openCodeFunction(openCode.dataset.file, openCode.dataset.name);
    return;
  }
  const kindChip = ev.target.closest('[data-file-kind]');
  if (kindChip) {
    S.code.fileKind = kindChip.dataset.fileKind || 'all';
    renderPanel();
    return;
  }
  const fileItem = ev.target.closest('[data-code-file]');
  if (fileItem) {
    await openCodeFile(fileItem.dataset.codeFile, fileItem.dataset.fileKindOf || 'other');
    return;
  }
  const fnItem = ev.target.closest('[data-open-fn]');
  if (fnItem) {
    if (!fnItem.dataset.file) { toast('这个节点没有文件路径', 'bad'); return; }
    await openCodeFunction(fnItem.dataset.file, fnItem.dataset.name);
    return;
  }
  if (ev.target.closest('[data-code-tree]')) {
    await toggleCodeTree();
    return;
  }
  const intent = ev.target.closest('[data-intent]');
  if (intent) {
    const action = intent.dataset.intent;
    if (action === 'start' || action === 'resume' || action === 'pause') await callEndpoint(action);
    else await callCommand(action);
    return;
  }
  const force = ev.target.closest('[data-force]');
  if (force) {
    const gate = force.dataset.force;
    const reason = window.prompt(`强制放行 ${gate} 的理由（会写入报告附录）：`, '人工确认放行');
    if (reason === null) return;
    await callCommand('gate.force', { gate, reason: String(reason).trim() || '人工放行' });
    return;
  }
  const chip = ev.target.closest('[data-task-filter]');
  if (chip) {
    S.taskFilter = chip.dataset.taskFilter;
    renderPanel();
    return;
  }
  const row = ev.target.closest('.task-row');
  if (row) {
    const id = row.dataset.taskId;
    if (S.expanded.has(id)) S.expanded.delete(id); else S.expanded.add(id);
    renderPanel();
    return;
  }
  const quick = ev.target.closest('[data-quick]');
  if (quick) {
    await sendChat(quick.dataset.quick);
    return;
  }
  if (ev.target.closest('#chat-send')) {
    await sendChat();
  }
}

function onPanelInput(ev) {
  const el = ev.target;
  if (!el || !el.id) return;
  if (el.id === 'task-search') {
    S.taskQuery = el.value;
    renderPanel();
    refocusInput('#task-search');
  } else if (el.id === 'code-file-q') {
    S.code.fileQ = el.value;
    renderPanel();
    refocusInput('#code-file-q');
  } else if (el.id === 'code-fn-q') {
    S.code.fnQuery = el.value;
    clearTimeout(fnSearchTimer);
    fnSearchTimer = setTimeout(async () => {
      if (!S.eid) return;
      await loadCodeFunctions();
      renderPanel();
      refocusInput('#code-fn-q');
    }, 300);
  } else if (el.id === 'chat-input') {
    S.chatDraft = el.value;
  }
}

let fnSearchTimer = null;
function refocusInput(sel) {
  const again = $(sel);
  if (!again) return;
  again.focus();
  const len = again.value.length;
  try { again.setSelectionRange(len, len); } catch (_) { /* 忽略 */ }
}

/* ---------------- 设置弹窗 ---------------- */

function closeModal() {
  $('#modal').hidden = true;
}

async function openSettings() {
  $('#modal-title').textContent = '设置';
  $('#modal-body').innerHTML = '<div class="muted small">加载中…</div>';
  $('#modal').hidden = false;
  try {
    const [health, st, models] = await Promise.all([
      api('/api/health'), api('/api/settings'), api('/api/models'),
    ]);
    const rt = st.runtime || {};
    const selected = (models && models.selected) || {};
    const runtimeBadge = health.runtime && health.runtime.ready
      ? `<span class="pill ok">${esc(health.runtime.kind)} · 就绪</span>`
      : `<span class="pill muted">${esc((health.runtime || {}).kind || 'mock')} · 未接真模型</span>`;
    const up = Number(health.uptimeSec) || 0;
    const upText = up >= 3600 ? `${Math.floor(up / 3600)}h ${Math.floor((up % 3600) / 60)}m` : `${Math.max(0, Math.floor(up / 60))}m ${up % 60}s`;
    const providers = (models.providers || []).map((p) => {
      const pModels = (models.models || []).filter((m2) => m2.provider === p.id);
      const chips = pModels.map((m2) => {
        const cur = selected.provider === p.id && selected.model === m2.id && rt.kind === 'openai';
        return `<button class="btn small ${cur ? 'primary' : ''}" data-select-model data-provider="${esc(p.id)}" data-model="${esc(m2.id)}"
          type="button" ${(!p.ready || cur) ? 'disabled' : ''}
          title="${p.ready ? '切换到该模型（写入 settings.json）' : '未配置 ' + esc(p.apiKeyEnv || 'API key') + '，不可选择'}">
          ${esc(m2.name || m2.id)}${cur ? '（当前）' : ''}</button>`;
      }).join(' ');
      return `<div class="provider-row">
        <div class="provider-head">
          <b>${esc(p.label || p.id)}</b>
          <span class="pill ${p.ready ? 'ok' : 'muted'}">${p.ready ? 'key 已配置 ' + esc(p.keyMasked || '') : '未配置 key'}</span>
          <span class="muted small mono">${esc(p.baseURL || '')}</span>
        </div>
        <div class="provider-models">${chips || '<span class="muted small">没有模型</span>'}</div>
        ${p.ready ? '' : `<div class="muted small">需要先在系统环境变量里设置 <code>${esc(p.apiKeyEnv || 'API_KEY')}</code>，重启服务后此处才会可用。</div>`}
      </div>`;
    }).join('');

    const recon = st.recon || {};
    const fofa = st.fofa || {};
    const limit = st.limits || {};
    $('#modal-body').innerHTML = `
      <div class="modal-sec">
        <div class="sec-title" style="margin-top:0">服务状态</div>
        <div class="kv-list">
          <div><span class="muted">版本</span> <b>${esc(health.name || '')} ${esc(health.version || '')}</b></div>
          <div><span class="muted">已运行</span> <b>${esc(upText)}</b></div>
          <div><span class="muted">模型运行时</span> ${runtimeBadge}</div>
          <div><span class="muted">当前配置</span> <span class="mono">kind=${esc(rt.kind || '')} model=${esc(rt.model || '（未填）')}</span></div>
        </div>
      </div>
      <div class="modal-sec">
        <div class="sec-title">大模型接口（OpenAI 兼容，写入 settings.json）</div>
        <div class="rt-form">
          <div class="rt-row">
            <label class="rt-label" for="rt-kind">运行时</label>
            <select id="rt-kind" class="input rt-grow">
              ${['openai', 'mock', 'dsh'].includes(rt.kind || '') ? '' : `<option value="${esc(rt.kind || '')}">${esc(rt.kind || '（未设置）')}</option>`}
              <option value="openai" ${rt.kind === 'openai' ? 'selected' : ''}>openai — OpenAI 兼容接口（调外部/中转大模型）</option>
              <option value="mock" ${rt.kind === 'mock' ? 'selected' : ''}>mock — 离线假模型（不联网，走规则兜底）</option>
              <option value="dsh" ${rt.kind === 'dsh' ? 'selected' : ''}>dsh — DeepSeek Harness 子进程</option>
            </select>
          </div>
          <div class="rt-row">
            <label class="rt-label" for="rt-baseurl">API 地址</label>
            <input id="rt-baseurl" class="input rt-grow mono" value="${esc(rt.baseUrl || '')}"
              placeholder="https://api.deepseek.com/v1" spellcheck="false" autocomplete="off">
          </div>
          <div class="rt-row">
            <label class="rt-label" for="rt-model">模型</label>
            <input id="rt-model" class="input rt-grow mono" value="${esc(rt.model || '')}"
              placeholder="deepseek-flash" spellcheck="false" autocomplete="off" list="rt-model-list">
            <datalist id="rt-model-list"></datalist>
            <button class="btn small" type="button" data-rt="probe" title="请求 /models 拉取上游可用模型，填入候选列表">获取模型</button>
          </div>
          <div class="rt-row">
            <label class="rt-label" for="rt-apikey">API Key</label>
            <input id="rt-apikey" type="password" class="input rt-grow mono" value=""
              placeholder="${rt.apiKeyMasked ? '已配置 ' + esc(rt.apiKeyMasked) + '（留空保持不变）' : 'sk-...'}" autocomplete="off">
          </div>
          <div class="rt-row">
            <label class="rt-label" for="rt-api">协议</label>
            <input id="rt-api" class="input rt-grow mono" value="${esc(rt.api || 'openai-completions')}" readonly>
          </div>
          <div class="rt-actions">
            <button class="btn small" type="button" data-rt="test">测试连接</button>
            <button class="btn small primary" type="button" data-rt="save">保存设置</button>
            <span id="rt-msg" class="small muted"></span>
          </div>
        </div>
      </div>
      <div class="modal-sec">
        <div class="sec-title">DSH 模型目录（环境变量方式，可选）</div>
        <div class="muted small" style="margin-bottom:8px">以下目录来自 DSH profile 与内置配置，密钥要用系统环境变量提供；当前 runtime 若走上面的 openai 表单，这里的切换不影响它。</div>
        ${providers || '<div class="muted small">没有可用的模型目录。</div>'}
      </div>
      <div class="modal-sec">
        <div class="sec-title">当前开关（只读，改 settings.json）</div>
        <div class="kv-list">
          <div><span class="muted">recon.cveEnabled（CVE 情报链）</span> <b>${recon.cveEnabled ? '开' : '关'}</b></div>
          <div><span class="muted">recon.fofaEnabled（FOFA 测绘）</span> <b>${recon.fofaEnabled ? '开' : '关'}</b></div>
          <div><span class="muted">recon.scanScope（G1 二进制扫描范围）</span> <b>${recon.scanScope === 'enhanced' ? '加强：HTTP 面 + 全部厂商自研' : '默认：HTTP 面（httpd + CGI）'}</b></div>
          <div><span class="muted">fofa.liveEnabled（在线查 FOFA）</span> <b>${fofa.liveEnabled ? '开' : '关'}</b>${fofa.keyMasked ? ` <span class="muted small">key ${esc(fofa.keyMasked)}</span>` : ''}</div>
          <div><span class="muted">limits</span> <span class="mono small">maxTasks=${esc(limit.maxTasks ?? '')} · maxConcurrent=${esc(limit.maxConcurrent ?? '')} · maxChains=${esc(limit.maxChains ?? '')}</span></div>
        </div>
      </div>`;
  } catch (e) {
    $('#modal-body').innerHTML = `<div class="banner bad">加载设置失败：${esc(e.message)}</div>`;
  }
}

/* ---- 设置弹窗里的「大模型接口」表单：探测模型 / 测试连接 / 保存 ---- */
function rtFormValues() {
  const out = {};
  const kind = $('#rt-kind');
  if (kind) out.kind = kind.value;
  const base = $('#rt-baseurl');
  if (base) out.baseUrl = base.value.trim();
  const model = $('#rt-model');
  if (model) out.model = model.value.trim();
  const api = $('#rt-api');
  if (api && api.value.trim()) out.api = api.value.trim();
  const key = $('#rt-apikey');
  if (key && key.value.trim()) out.apiKey = key.value.trim();   // 留空表示不改动已存的 key
  return out;
}

function rtMsg(html, cls) {
  const el = $('#rt-msg');
  if (!el) { toast(html.replace(/<[^>]+>/g, ''), cls || 'info'); return; }
  el.className = 'small ' + (cls === 'ok' ? 'ok-text' : cls === 'bad' ? 'bad-text' : 'muted');
  el.innerHTML = html;
}

async function onRuntimeAction(action) {
  const btn = document.querySelector(`[data-rt="${action}"]`);
  const label = btn ? btn.textContent : '';
  if (btn) btn.disabled = true;
  if (action === 'probe') rtMsg('正在请求 /models …');
  if (action === 'test') rtMsg('正在向模型发送测试消息 …');
  if (action === 'save') rtMsg('正在保存 …');
  try {
    if (action === 'probe') {
      const v = rtFormValues();
      const res = await api('/api/models/probe', {
        method: 'POST', body: { baseUrl: v.baseUrl || '', apiKey: v.apiKey || '', kind: v.kind || '' },
      });
      if (!res.ok) { rtMsg('获取失败：' + esc(res.error || '未知错误'), 'bad'); return; }
      const list = $('#rt-model-list');
      if (list) list.innerHTML = (res.models || []).map((m) => `<option value="${esc(m)}"></option>`).join('');
      const cur = $('#rt-model');
      rtMsg(`拿到 <b>${esc(res.count)}</b> 个模型（${esc(res.latencyMs)} ms）｜` +
        `${esc((res.models || []).slice(0, 8).join(', '))}${(res.models || []).length > 8 ? ' …' : ''}` +
        ` → 点模型输入框会出下拉`, 'ok');
      if (cur) { cur.focus(); }
      return;
    }
    if (action === 'test') {
      const res = await api('/api/runtime/test', { method: 'POST', body: rtFormValues() });
      if (!res.ok) { rtMsg('连接失败：' + esc(res.error || '未知错误'), 'bad'); return; }
      if (res.kind === 'mock') { rtMsg('当前是 mock 离线运行时：不连接外部，流程走规则兜底。', 'info'); return; }
      rtMsg(`连接成功 · 模型 <b>${esc(res.model || '')}</b> · 回复「${esc(res.reply || '')}」· ${esc(res.latencyMs)} ms`, 'ok');
      return;
    }
    if (action === 'save') {
      const v = rtFormValues();
      if (v.kind !== 'mock') {
        if (!v.baseUrl) { rtMsg('保存失败：API 地址不能为空', 'bad'); return; }
        if (!v.model) { rtMsg('保存失败：模型名不能为空', 'bad'); return; }
        if (v.kind !== 'dsh' && !v.apiKey) {
          const stored = $('#rt-apikey') && $('#rt-apikey').placeholder.includes('已配置');
          if (!stored) { rtMsg('保存失败：还没有填 API Key', 'bad'); return; }
        }
      }
      await api('/api/settings', { method: 'POST', body: { runtime: v } });
      toast('已保存模型接口设置', 'ok');
      await loadRuntimeBadge();
      await openSettings();
      return;
    }
  } catch (e) {
    rtMsg('操作失败：' + esc(e.message), 'bad');
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = label; }
  }
}

async function onModalClick(ev) {
  const rtBtn = ev.target.closest('[data-rt]');
  if (rtBtn) {
    if (!rtBtn.disabled) await onRuntimeAction(rtBtn.dataset.rt);
    return;
  }
  const btn = ev.target.closest('[data-select-model]');
  if (!btn) return;
  if (btn.disabled) return;
  const provider = btn.dataset.provider;
  const model = btn.dataset.model;
  const ok = window.confirm(`将把模型切换为「${model}」（供应商 ${provider}），并写入 settings.json。\n确定继续？`);
  if (!ok) return;
  try {
    await api('/api/models/select', { method: 'POST', body: { provider, model } });
    toast('已切换模型：' + model, 'ok');
    await loadRuntimeBadge();
    await openSettings();
  } catch (e) {
    toast('切换失败：' + e.message, 'bad');
  }
}

function bindEvents() {
  $('#theme-btn').addEventListener('click', () => {
    const cur = document.documentElement.dataset.theme === 'light' ? 'dark' : 'light';
    document.documentElement.dataset.theme = cur;
    localStorage.setItem('oc-theme', cur);
  });
  $('#settings-btn').addEventListener('click', openSettings);
  $('#token-badge').addEventListener('click', openUsageModal);
  $('#modal-close').addEventListener('click', closeModal);
  $('#modal').addEventListener('click', (ev) => {
    if (ev.target === $('#modal')) closeModal();
    else onModalClick(ev);
  });
  document.addEventListener('keydown', (ev) => {
    if (ev.key === 'Escape' && !$('#modal').hidden) closeModal();
  });
  $('#refresh-btn').addEventListener('click', async () => {
    await loadRuntimeBadge();
    loadUsage();
    S.code.loaded = false;
    try { await loadTargets(); } catch (_) { /* 忽略 */ }
    await refreshView();
    renderAll();
  });
  $('#new-target-btn').addEventListener('click', () => {
    S.showTargetForm = !S.showTargetForm;
    $('#target-form').hidden = !S.showTargetForm;
    if (S.showTargetForm) {
      const first = $('#target-form').querySelector('input[name="brand"]');
      if (first) first.focus();
    }
  });
  $('#close-target-form').addEventListener('click', () => {
    S.showTargetForm = false;
    $('#target-form').hidden = true;
  });
  $('#target-form').addEventListener('submit', onCreateTarget);
  $('#target-list').addEventListener('click', async (ev) => {
    const card = ev.target.closest('[data-target-id]');
    if (!card) return;
    const tid = card.dataset.targetId;
    if (tid === S.activeTargetId) { renderAll(); return; }
    await openTarget(tid);
  });
  $('#run-list').addEventListener('click', async (ev) => {
    const card = ev.target.closest('[data-eid]');
    if (!card) return;
    await selectEngagement(card.dataset.eid);
  });
  $('#new-run-btn').addEventListener('click', onCreateRun);
  $('#tabs').addEventListener('click', async (ev) => {
    const tab = ev.target.closest('[data-tab]');
    if (!tab) return;
    setTab(tab.dataset.tab);
    renderTabs();
    if (S.tab === 'prompts') await loadPrompts();
    renderPanel();
  });
  $('#status-bar').addEventListener('click', onActClick);
  $('#panel').addEventListener('click', onPanelClick);
  // <details> 的 toggle 不冒泡，用捕获阶段监听：展开时按需取该条全文
  $('#panel').addEventListener('toggle', (ev) => {
    const d = ev.target && ev.target.closest ? ev.target.closest('[data-prompt-detail]') : null;
    if (!d) return;
    const key = d.dataset.promptDetail;
    if (d.open) {
      S.prompts.open.add(key);
      loadPromptDetail(key);
    } else {
      S.prompts.open.delete(key);
    }
  }, true);
  $('#panel').addEventListener('input', onPanelInput);
  $('#panel').addEventListener('keydown', (ev) => {
    if (ev.target && ev.target.id === 'chat-input' && ev.key === 'Enter') {
      ev.preventDefault();
      sendChat();
    }
  });
}

async function init() {
  const saved = localStorage.getItem('oc-theme');
  if (saved === 'light' || saved === 'dark') document.documentElement.dataset.theme = saved;
  const hashTab = location.hash.replace('#', '');
  if (TABS.some(([id]) => id === hashTab)) S.tab = hashTab;
  bindEvents();
  await loadRuntimeBadge();
  loadUsage();
  setInterval(loadUsage, 5000);
  try { await loadTargets(); } catch (e) { toast('加载目标失败：' + e.message, 'bad'); }
  let opened = false;
  if (S.activeTargetId) {
    const t = S.targets.find((x) => x.id === S.activeTargetId);
    const runs = (t && t.engagements) || [];
    if (runs.length) {
      await selectEngagement(runs[0].id);
      opened = true;
    }
  }
  if (!opened) renderAll();
  setInterval(poll, 3000);
  if (location.hash === '#settings') openSettings();
  if (location.hash === '#usage') openUsageModal();
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', init);
} else {
  init();
}
