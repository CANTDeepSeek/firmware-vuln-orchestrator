'use strict';

/* ============================================================
 * Oracle · 漏洞分析编排台 — 纯静态前端（无构建 / 无依赖）
 * 数据只走同源 /api。后端文本一律经 textContent 或 escapeHtml 进入 DOM；
 * 唯一的 innerHTML 是 MD.render() 的转义输出（见 reportBody）。
 * ============================================================ */

/* ---------- 1. 常量 ---------- */
const VERSION = '1.0.0'; const THEME_KEY = 'oracle-theme'; const TABS = [
  // 顺序按"快速了解现状"排：先看现状/在干什么/链/代码，评分卡与审计是慢读材料，放最后。
  { id: 'commander', label: '指挥官', icon: 'chat' }, { id: 'workflow', label: '工作流', icon: 'grid' },
  { id: 'ledger', label: '链路台账', icon: 'layers' },
  { id: 'panorama', label: '全景图', icon: 'tree' },
  { id: 'code', label: '代码', icon: 'code' },
  { id: 'tree', label: '调用树', icon: 'layers' },
  { id: 'oversight', label: '监督', icon: 'alert' },
  { id: 'report', label: '报告', icon: 'doc' },
  { id: 'scorecard', label: '评分卡', icon: 'chart' },
  { id: 'audit', label: '审计', icon: 'shieldcheck' },];
const PHASES = { intake: '建档', recon: '侦察', marking: '标记', analysis: '分析', judging: '评审', audit: '审计', reporting: '成文', done: '交付' };
const STATUS_LABELS = { running: '运行中', paused: '已暂停', done: '已交付', completed: '已完成', idle: '待启动', error: '异常', stopped: '已停止' };
const AGENT_STATUS = { idle: '待命', working: '工作中', blocked: '阻塞', done: '完成', error: '错误' };
const TASK_STATUS = { queued: '排队', running: '执行中', done: '完成', failed: '失败', blocked: '阻塞', cancelled: '已取消' };
const CHAIN_STATUS = { candidate: '候选', verified: '已验证', rejected: '已否决', duplicate: '重复', infeasible: '不可行', patched: '已修补' };
const GATE_STATUS = { pending: '待过', pass: '已通过', fail: '未通过', forced: '已放行' }; const VERDICT = { pass: '通过', fail: '不通过', 'needs-fix': '需修复' };
const CONFIDENCE = { low: '低', medium: '中', high: '高' }; const ROLE_LABELS = { recon: '侦察', marker: '标记', analysis: '分析', judger: '评审', inspector: '监督', env: '环境准备', commander: '指挥' };
const ROLE_ORDER = ['env', 'recon', 'marker', 'analysis', 'judger', 'inspector']; const ROLE_TONE = { env: 'ok', recon: 'accent', marker: 'purple', analysis: 'info', judger: 'warn', inspector: 'danger', commander: 'ok' };
const TASK_GROUPS = [
  { id: 'running', label: '进行中' }, { id: 'queued', label: '排队' }, { id: 'blocked', label: '阻塞' },
  { id: 'done', label: '完成' }, { id: 'failed', label: '失败' }, { id: 'cancelled', label: '已取消' },];
const WF_FILTERS = [{ id: 'all', label: '全部' }, { id: 'focus', label: '我关心的' }, { id: 'done', label: '完成' }]; const LEDGER_FILTERS = [
  { id: 'all', label: '全部状态' }, { id: 'reviewing', label: '审核中' }, { id: 'pendingReview', label: '待审核' }, { id: 'concluded', label: '已定论' },
  { id: 'authPre', label: '认证前（不用登录）' }, { id: 'authPost', label: '认证后（需登录）' },
  { id: 'authLocal', label: '内部入口（库/ELF）' }, { id: 'authUnknown', label: '鉴权未知' },
  { id: 'outOfScope', label: '范围外（.ko/文件系统工具）' },
  { id: 'scored', label: '有分' }, { id: 'pending', label: '待定（证据不足）' },
  { id: 'zero', label: '已定罪 0 分' }, { id: 'unscored', label: '未评' },
  { id: 'candidate', label: '候选' }, { id: 'verified', label: '已验证' },
  { id: 'rejected', label: '已否决' }, { id: 'duplicate', label: '重复' }, { id: 'infeasible', label: '不可行' }, { id: 'patched', label: '已修补' },]; const SCORE_DIMS = [
  { key: 'reachability', label: '可达性', max: 20 }, { key: 'controllability', label: '可控性', max: 20 },
  { key: 'bypass', label: '绕过性', max: 15 }, { key: 'exploitability', label: '可利用性', max: 15 },
  { key: 'fidelity', label: '还原度', max: 15 }, { key: 'novelty', label: '新颖度', max: 15 },];
const RUBRIC_LABELS = { evidence: '证据', sampling: '抽样', coverage: '覆盖', consistency: '一致性', reproducibility: '可复现' }; const DEFAULT_GATES = [
  { id: 'G0', name: '建档', detail: '目标品牌/型号已填' },
  { id: 'G1', name: '侦察交叉核对', detail: '需要 2 份侦察报告 + 3 条 FOFA 抽样 + 冲突清零' },
  { id: 'G2', name: '标记覆盖', detail: '覆盖台账 + ≥1 条候选链 + 无重复任务' },
  { id: 'G3', name: '分析收敛', detail: '所有候选链有结论或明确阻塞' },
  { id: 'G4', name: '评审评分', detail: '每条链有评分 + 高分链双评审' },
  { id: 'G5', name: '审计完成', detail: 'recon / marker / analysis 三类审计完成' },]; const ROLES = [
  ['侦察', '两名侦察兵并行收集指纹、NVD 与 FOFA 抽样，并交叉核对结论。'],
  ['标记', '把攻击面拆成函数级覆盖台账，产出候选的 source → sink 数据流链。'],
  ['分析', '并行追踪数据流、静态取证，必要时请求仿真复现。'],
  ['评审', '六维打分、双评审与审计补漏，最后成文交付。'],]; const EXAMPLES = [
  '优先看未授权的路径穿越，先别管需要登录的链',
  '把分析 agent 扩到 12 个，重点覆盖 /portal/apis',
  '对高分链做一轮补漏，看看有没有绕过固件签名校验的路径',]; const DEFAULT_METRICS = {
  tasksTotal: 0, tasksDone: 0, tasksOpen: 0, tasksFailed: 0, chains: 0, chainsVerified: 0,
  chainsRejected: 0, cves: 0, kev: 0, functionsAnalyzed: 0, coverage: null,
  coverageDetail: { code: { analyzed: 0, total: 0, ratio: null }, libc: { analyzed: 0, total: 0, ratio: null } },
  agentsActive: 0, agentsTotal: 0, }; const TONE_BY_STATUS = {
  running: 'accent', working: 'accent', idle: 'muted', paused: 'warn', blocked: 'warn',
  done: 'ok', completed: 'ok', verified: 'ok', pass: 'ok', forced: 'purple',
  failed: 'danger', error: 'danger', rejected: 'danger', fail: 'danger',
  queued: 'muted', pending: 'muted', candidate: 'info', 'needs-fix': 'warn',
  duplicate: 'muted', infeasible: 'muted', patched: 'purple', cancelled: 'muted',
  low: 'muted', medium: 'warn', high: 'danger', critical: 'danger', info: 'info', }; const ICONS = {
  brand: [['path', { d: 'M12 2.5 20 6v6.3c0 4.8-3.4 8.6-8 9.4-4.6-.8-8-4.6-8-9.4V6l8-3.5Z' }], ['path', { d: 'M12 8v4.5l3 2' }]],
  menu: [['path', { d: 'M4 7h16M4 12h16M4 17h16' }]],
  plus: [['path', { d: 'M12 5v14M5 12h14' }]],
  gear: [['circle', { cx: 12, cy: 12, r: 3.2 }], ['path', { d: 'M12 2.8v2.4M12 18.8v2.4M2.8 12h2.4M18.8 12h2.4M5.5 5.5l1.7 1.7M16.8 16.8l1.7 1.7M18.5 5.5l-1.7 1.7M7.2 16.8l-1.7 1.7' }]],
  sun: [['circle', { cx: 12, cy: 12, r: 4 }], ['path', { d: 'M12 2v2M12 20v2M2 12h2M20 12h2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M19.1 4.9l-1.4 1.4M6.3 17.7l-1.4 1.4' }]],
  moon: [['path', { d: 'M20.5 14.2A8.5 8.5 0 0 1 9.8 3.5a8.5 8.5 0 1 0 10.7 10.7Z' }]],
  play: [['path', { d: 'M8 5.5 18.5 12 8 18.5v-13Z' }]],
  pause: [['path', { d: 'M9 5v14M15 5v14' }]],
  close: [['path', { d: 'M6 6l12 12M18 6 6 18' }]],
  check: [['path', { d: 'm4.5 12.5 5 5L19.5 6.5' }]],
  alert: [['path', { d: 'M12 3.5 21 20H3l9-16.5Z' }], ['path', { d: 'M12 9v5M12 17v.5' }]],
  clock: [['circle', { cx: 12, cy: 12, r: 8.5 }], ['path', { d: 'M12 7v5l3 2' }]],
  refresh: [['path', { d: 'M20 11a8 8 0 1 0-2.4 6.4' }], ['path', { d: 'M20 5v6h-6' }]],
  send: [['path', { d: 'M4 12 20 4l-6 16-2.8-6.2L4 12Z' }]],
  copy: [['rect', { x: 9, y: 9, width: 11, height: 11, rx: 2 }], ['path', { d: 'M5 15V6a2 2 0 0 1 2-2h9' }]],
  download: [['path', { d: 'M12 4v10M8 11l4 4 4-4M5 19h14' }]],
  doc: [['path', { d: 'M7 3h7l4 4v14H7z' }], ['path', { d: 'M14 3v4h4' }]],
  chart: [['path', { d: 'M5 20V10M12 20V4M19 20v-7' }]],
  layers: [['path', { d: 'm12 3 9 5-9 5-9-5 9-5Z' }], ['path', { d: 'm3 13 9 5 9-5' }]],
  code: [['path', { d: 'm8 6-5 6 5 6' }], ['path', { d: 'm16 6 5 6-5 6' }]],
  grid: [['rect', { x: 4, y: 4, width: 7, height: 7, rx: 1.6 }], ['rect', { x: 13, y: 4, width: 7, height: 7, rx: 1.6 }], ['rect', { x: 4, y: 13, width: 7, height: 7, rx: 1.6 }], ['rect', { x: 13, y: 13, width: 7, height: 7, rx: 1.6 }]],
  chat: [['path', { d: 'M4 5h16v11H9l-5 4V5Z' }]],
  shieldcheck: [['path', { d: 'M12 3l7 3v5.5c0 4.2-3 7.6-7 8.5-4-.9-7-4.3-7-8.5V6l7-3Z' }], ['path', { d: 'm9 12 2 2 4-4' }]],
  radar: [['circle', { cx: 12, cy: 12, r: 8.5 }], ['circle', { cx: 12, cy: 12, r: 3.6 }], ['path', { d: 'M12 12l5.5-4' }]],
  chevronRight: [['path', { d: 'm9 6 6 6-6 6' }]], };

/* ---------- 2. 基础工具 ---------- */
const ESCAPE_MAP = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
function escapeHtml(value) { return String(value == null ? '' : value).replace(/[&<>"']/g, (ch) => ESCAPE_MAP[ch]); }
function arr(value) { return Array.isArray(value) ? value.filter((item) => item && typeof item === 'object') : []; }
function strList(value) { return Array.isArray(value) ? value.map((item) => str(item)).filter(Boolean) : []; }
function str(value, fallback = '') { return typeof value === 'string' ? value : value == null ? fallback : String(value); }
function numOrNull(value) {
  if (typeof value === 'number') return Number.isFinite(value) ? value : null;
  if (typeof value === 'string' && value.trim() !== '') { const n = Number(value); return Number.isFinite(n) ? n : null; }
  return null; }
function fmtInt(value) { const n = numOrNull(value); return n === null ? '—' : String(Math.round(n)); }
function fmtScore(value) { const n = numOrNull(value); return n === null ? '—' : Number.isInteger(n) ? String(n) : n.toFixed(1); }
function fmtPct(value) { const n = numOrNull(value); return n === null ? '—' : `${Math.round(n <= 1 ? n * 100 : n)}%`; }
function clamp01(value) { const n = numOrNull(value); return n === null ? 0 : Math.max(0, Math.min(1, n > 1 && n <= 100 ? n / 100 : n)); }
function pad2(n) { return String(n).padStart(2, '0'); }
function fmtTime(value) {
  const t = Date.parse(str(value));
  if (!Number.isFinite(t)) return '—'; const d = new Date(t); return `${pad2(d.getMonth() + 1)}-${pad2(d.getDate())} ${pad2(d.getHours())}:${pad2(d.getMinutes())}`; }
function fmtClock(value) { const t = Date.parse(str(value)); if (!Number.isFinite(t)) return ''; const d = new Date(t); return `${pad2(d.getHours())}:${pad2(d.getMinutes())}`; }
function fmtDuration(from, to) {
  const a = Date.parse(str(from));
  if (!Number.isFinite(a)) return '—'; const b = to ? Date.parse(str(to)) : Date.now();
  if (!Number.isFinite(b) || b < a) return '—'; const s = Math.round((b - a) / 1000); const m = Math.floor(s / 60);
  return s < 60 ? `${s}s` : m < 60 ? `${m}m ${pad2(s % 60)}s` : `${Math.floor(m / 60)}h ${pad2(m % 60)}m`; }
function fmtDurationMs(value) {
  const ms = numOrNull(value);
  if (ms === null || ms <= 0) return '—';
  const s = Math.round(ms / 1000);
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  return m < 60 ? `${m}m ${pad2(s % 60)}s` : `${Math.floor(m / 60)}h ${pad2(m % 60)}m`; }
function truncate(text, max = 80) { const value = str(text); return value.length > max ? `${value.slice(0, max - 1)}…` : value; }
function labelOf(map, key, fallback = '未知') { const k = str(key); return k && map[k] ? map[k] : k || fallback; }
function toneOf(status) { return TONE_BY_STATUS[str(status)] || 'muted'; }

/* ---------- 3. DOM 构造器 ---------- */
const SVG_NS = 'http://www.w3.org/2000/svg';
function h(tag, props, ...children) {
  const node = document.createElement(tag);
  if (props) for (const [key, value] of Object.entries(props)) {
    if (value == null || value === false) continue;
    if (key === 'class') node.className = value;
    else if (key === 'text') node.textContent = str(value);
    else if (key === 'style') Object.assign(node.style, value);
    else if (key === 'attrs') for (const [name, v] of Object.entries(value)) { if (v != null && v !== false) node.setAttribute(name, String(v)); }
    else if (key === 'dataset') for (const [name, v] of Object.entries(value)) { if (v != null) node.dataset[name] = String(v); }
    else if (key === 'on') for (const [name, fn] of Object.entries(value)) node.addEventListener(name, fn);
    else node[key] = value; }
  for (const child of children.flat(Infinity)) {
    if (child == null || child === false || child === '') continue;
    node.append(typeof child === 'object' && typeof child.nodeType === 'number' ? child : document.createTextNode(String(child))); }
  return node; }
const div = (cls, ...kids) => h('div', cls ? { class: cls } : null, ...kids); const span = (cls, ...kids) => h('span', cls ? { class: cls } : null, ...kids);
const actionBtn = (cls, action, arg, ...kids) => h('button', {
  class: cls, attrs: { type: 'button' }, dataset: { action, arg: arg == null ? null : String(arg) },
}, ...kids);
function icon(name, size = 16, extraClass = '') {
  const svg = document.createElementNS(SVG_NS, 'svg'); const attrs = {
    class: extraClass ? `ic ${extraClass}` : 'ic', viewBox: '0 0 24 24', width: String(size), height: String(size),
    fill: 'none', stroke: 'currentColor', 'stroke-width': '1.7', 'stroke-linecap': 'round', 'stroke-linejoin': 'round',
    'aria-hidden': 'true', focusable: 'false', };
  for (const [key, value] of Object.entries(attrs)) svg.setAttribute(key, value);
  for (const [tag, pathAttrs] of ICONS[name] || []) {
    const child = document.createElementNS(SVG_NS, tag);
    for (const [key, value] of Object.entries(pathAttrs)) child.setAttribute(key, String(value));
    svg.append(child); }
  return svg; }
function badge(text, tone = 'muted') { return h('span', { class: `badge tone-${tone}`, text: str(text) }); }
function dot(tone = 'muted', extra = '') { return h('span', { class: `dot tone-${tone} ${extra}`.trim(), attrs: { 'aria-hidden': 'true' } }); }
function detailLine(label, value, mono = false) { return div('detail-line', span('detail-k', label), h('span', { class: mono ? 'detail-v mono' : 'detail-v', text: str(value) })); }
function sectionBlock(title, ...content) { return div('section', h('h3', { class: 'section-title', text: title }), ...content); }
function kvGrid(rows) {
  const box = div('kv');
  for (const row of rows) if (row) box.append(span('kv-k', row[0]), h('span', { class: row[2] ? 'kv-v mono' : 'kv-v', text: str(row[1]) || '—' })); return box; }
function tableCell(cell) {
  if (cell && typeof cell === 'object' && cell.nodeType) return h('td', {}, cell);
  if (Array.isArray(cell)) return h('td', { class: cell[1] || null, text: str(cell[0]) }); return h('td', { text: str(cell) }); }
function dataTable(headers, rows, cls = 'data-table') {
  return div('table-scroll', h('table', { class: cls },
    h('thead', {}, h('tr', {}, ...headers.map((text) => h('th', { text })))),
    h('tbody', {}, ...rows.map((row) => h('tr', {}, ...row.map(tableCell)))))); }
let uidCounter = 0;
function nextUid() { uidCounter += 1; return uidCounter; }

/* ---------- 4. 状态与 API ---------- */
const store = {
  targets: [], activeTargetId: null, engagementId: null, view: null, settings: null, models: null,
  report: { status: 'idle', key: null, pendingKey: null, data: null, error: null },
  ui: {
    tab: 'commander', wfFilter: 'all', ledgerFilter: 'all', ledgerSort: 'score', expanded: new Set(),
    busy: new Set(), flash: new Map(), sending: false, draft: '', error: null, conn: 'idle',
    reconnectAttempt: 0, drawer: false, theme: 'dark', bootError: null, }, };
const dom = { topbar: null, banners: null, sidebar: null, tabs: null, panel: null, toast: null, modal: null, backdrop: null };
const REDUCED_MOTION = typeof window !== 'undefined' && typeof window.matchMedia === 'function'
  && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
class HttpError extends Error {
  constructor(message, status, code) { super(message); this.name = 'HttpError'; this.status = status; this.code = code; } }
async function api(path, options = {}) {
  const { method = 'GET', body, timeout = 20000 } = options; const controller = new AbortController(); const timer = setTimeout(() => controller.abort(), timeout);
  try {
    const res = await fetch(path, {
      method, cache: 'no-store',
      headers: body === undefined ? { Accept: 'application/json' } : { Accept: 'application/json', 'Content-Type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: controller.signal, }); const raw = await res.text(); let data = null;
    if (raw) { try { data = JSON.parse(raw); } catch { data = null; } }
    if (!res.ok) {
      const info = data && data.error && typeof data.error === 'object' ? data.error : null;
      throw new HttpError((info && info.message) || `请求失败（HTTP ${res.status}）`, res.status, info && info.code); }
    return data; } catch (error) {
    if (error instanceof HttpError) throw error;
    if (error && error.name === 'AbortError') throw new Error('请求超时，请检查后端是否在运行');
    throw new Error('无法连接后端服务（/api）'); } finally { clearTimeout(timer); } }

/* ---------- 5. 视图归一化与选择器 ---------- */
function normalizeScores(raw) {
  const src = raw && typeof raw === 'object' ? raw : {}; return {
    average: numOrNull(src.average), verifiedAverage: numOrNull(src.verifiedAverage),
    distribution: src.distribution && typeof src.distribution === 'object' ? src.distribution : {}, }; }
/** 空 view / 缺字段 / 脏字段都落到安全默认值；返回 null 表示没有任务。 */
function normalizeView(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null; const src = raw.view && typeof raw.view === 'object' && raw.view.engagement ? raw.view : raw;
  const eng = src.engagement;
  if (!eng || typeof eng !== 'object' || Array.isArray(eng)) return null; const metrics = eng.metrics && typeof eng.metrics === 'object' ? eng.metrics : {}; return {
    engagement: Object.assign({}, eng, {
      id: str(eng.id), status: str(eng.status), phase: str(eng.phase),
      phaseLabel: str(eng.phaseLabel), progress: numOrNull(eng.progress),
      metrics: Object.assign({}, DEFAULT_METRICS, metrics), }),
    target: src.target && typeof src.target === 'object' ? src.target : null,
    gates: arr(src.gates), intents: arr(src.intents), goals: arr(src.goals),
    coverageSupervisor: src.coverageSupervisor || null,
    panorama: src.panorama && typeof src.panorama === 'object' ? src.panorama : null,
    coverage: arr(src.coverage),
    workflowAudit: src.workflowAudit || null, oversight: arr(src.oversight),
    agents: arr(src.agents), tasks: arr(src.tasks), chains: arr(src.chains),
    functions: arr(src.functions), findings: arr(src.findings), audits: arr(src.audits),
    messages: arr(src.messages), logs: arr(src.logs),
    scores: normalizeScores(src.scores),
    report: src.report && typeof src.report === 'object' ? src.report : { available: false }, }; }
function currentEngagement() { return store.view ? store.view.engagement : null; }
function viewKey() {
  if (!store.view) return ''; const report = store.view.report || {}; return `${str(store.view.engagement.id)}|${str(report.generatedAt)}|${str(report.path)}`; }
function hasEngagement() { return Boolean(store.engagementId && store.view); }
function activeTarget() {
  const selectedId = str(store.activeTargetId); const selected = store.targets.find((item) => str(item.id) === selectedId); const viewTarget = store.view && store.view.target;
  if (viewTarget && str(viewTarget.id) === selectedId) return viewTarget; return selected || viewTarget || store.targets[0] || null; }
function engagementList(target) {
  const list = arr(target && target.engagements).slice(); const current = currentEngagement(); const viewTargetId = store.view && store.view.target ? str(store.view.target.id) : '';
  if (current && current.id && (!viewTargetId || viewTargetId === str(target && target.id))
    && !list.some((item) => str(item.id) === str(current.id))) list.push(current); return list.sort((a, b) => (Date.parse(str(b.createdAt)) || 0) - (Date.parse(str(a.createdAt)) || 0)); }
function latestEngagement(target) { return engagementList(target)[0] || null; }
function mergedGates(view) {
  const found = new Map();
  for (const gate of arr(view && view.gates)) found.set(str(gate.id), gate); const list = DEFAULT_GATES.map((base) => Object.assign({}, base, found.get(base.id) || {}));
  for (const [id, gate] of found) if (!DEFAULT_GATES.some((base) => base.id === id)) list.push(gate); return list; }
function isBusy(key) { return store.ui.busy.has(key); }
function setBusy(key, on) { if (on) store.ui.busy.add(key); else store.ui.busy.delete(key); }
function isFlashing(key) { const at = store.ui.flash.get(key); return Boolean(at && Date.now() - at < 900); }

/* ---------- 6. 渲染调度 ---------- */
let renderTimer = null;
let lastRenderAt = 0; let lastSignature = '';
function render() {
  if (!dom.panel || renderTimer) return;
  // 浏览器在后台标签页时整页重绘毫无意义：推迟到重新可见时再画
  if (document.hidden) { store.ui.pendingRender = true; return; }
  const wait = Math.max(0, 90 - (performance.now() - lastRenderAt));
  // 合并同一窗口内的 SSE 事件，避免每个 task.updated 都整页重建造成频闪
  renderTimer = setTimeout(() => {
    renderTimer = null;
    lastRenderAt = performance.now();
    renderNow();
  }, wait); }
function viewSignature() {
  const v = store.view; if (!v) return 'none';
  const e = v.engagement || {}; const m = e.metrics || {};
  // 注意：flashDone 只在 renderWorkflow 里懒创建，首屏（commander tab）还没跑过，
  // 这里直接取 .length 会抛 TypeError，导致整个 renderNow 中断、页面全白。
  const flash = store.ui.flashDone ? store.ui.flashDone.length : 0;
  const expanded = store.ui.expanded ? store.ui.expanded.size : 0;
  const tab = str(store.ui.tab);
  const base = [tab, e.phase, e.status, store.ui.drawer ? 1 : 0, expanded];
  // 代码页/报告页不看 token、agent 数这些高频变化的指标：
  // 把它们算进签名会导致 90ms 一次全量重绘，滚动永远被重置。
  if (tab === 'code' || tab === 'report') {
    // chainId 必须进签名：两条不同的链经常指向同一个函数（比如都落在 sub_8051348），
    // 只认 name 的话点链不会重绘，看起来就是"点了没反应，得再点一次代码选项卡"。
    return [...base, arr(v.chains).length, codeState().chainId, codeState().name,
      codeState().mode, codeState().file, codeState().sideTab,
      codeState().showOriginal ? 1 : 0].join('|');
  }
  // 全景图一屏几百行，重建一次就是几千个节点：只认和它自己有关的状态。
  if (tab === 'panorama') {
    const pano = store.panorama || {};
    return [...base, pano.loaded ? 1 : 0, pano.loading ? 1 : 0, pano.kind, pano.query,
      pano.limit, pano.openPath, pano.mode, (pano.files || []).length,
      (pano.content && pano.content.path) || ''].join('|');
  }
  return [...base, m.tasksDone, m.tasksOpen, m.agentsActive, m.tokens, m.costCny,
    m.chains, m.findings, arr(v.tasks).length, arr(v.chains).length,
    arr(v.agents).length, arr(v.events).length, arr(v.findings).length,
    (v.logs || []).length, flash].join('|'); }
function renderNow() {
  try {
    const signature = viewSignature();
    // 内容没变就不重建 DOM：这是"界面卡"的主因，SSE 每秒几十条事件会触发整页重绘。
    if (signature === lastSignature && !store.ui.forceRender) return;
    lastSignature = signature;
    // 用户主动操作要求重绘时，绕过面板缓存（缓存签名只看视图级状态）
    store.ui.panelBypass = Boolean(store.ui.forceRender);
    store.ui.forceRender = false;
  } catch (error) {
    // 签名计算绝不能拖垮渲染：出错就照常重绘一次。
    lastSignature = '';
  }
  const snapshot = captureUiState();
  document.body.classList.toggle('drawer-open', Boolean(store.ui.drawer));
  document.body.classList.toggle('nav-collapsed', Boolean(store.ui.navCollapsed));
  if (dom.backdrop) dom.backdrop.hidden = !store.ui.drawer;
  renderTopbar(); renderSidebar(); renderTabs(); renderPanel(); renderBanners();
  restoreUiState(snapshot);
  if (store.ui.tab === 'code') codeAutoPick();
  if (store.ui.tab === 'report') ensureReport(); }
// 通用滚动键：class 组合 + 同类序号，重绘后还能找回同一个容器
function scrollKeyOf(el) {
  const cls = String(el.className || '').split(/\s+/).filter(Boolean).join('.');
  if (!cls) return '';
  let index = 0;
  const parent = el.parentElement;
  if (parent) {
    for (const node of parent.children) {
      if (node === el) break;
      if (String(node.className || '').split(/\s+/).filter(Boolean).join('.') === cls) index += 1;
    }
  }
  return `${cls}#${index}`;
}
function collectScrollEls(root) {
  const out = [];
  if (!root || !root.querySelectorAll) return out;
  for (const el of root.querySelectorAll('*')) {
    if (el.scrollHeight - el.clientHeight > 8) out.push(el);
  }
  return out;
}
function captureUiState() {
  const state = { panelScroll: 0, focusKey: null, selection: null, chatScroll: 0, chatPinned: true,
    scrolls: {}, auto: {} };
  if (!dom.panel) return state;
  state.panelScroll = dom.panel.scrollTop; const active = document.activeElement;
  if (active && dom.panel.contains(active) && active.dataset && active.dataset.focusKey) {
    state.focusKey = active.dataset.focusKey;
    if (typeof active.selectionStart === 'number') state.selection = [active.selectionStart, active.selectionEnd]; }
  // 通用滚动位置保存：伪代码/汇编/任务列表这些容器重绘后必须回到原位，
  // 否则一边跑任务一边往下拉，每 90ms 就被重置回顶部（看起来像"回弹"）。
  for (const el of dom.panel.querySelectorAll('[data-scroll-key]')) {
    const key = el.dataset.scrollKey;
    if (key) state.scrolls[key] = { top: el.scrollTop, height: el.scrollHeight, client: el.clientHeight };
  }
  // 没有 data-scroll-key 的滚动容器（台账列表、全景图列表、工作流、任务流…）也一起记下来
  for (const el of collectScrollEls(dom.panel)) {
    if (el.dataset && el.dataset.scrollKey) continue;
    const key = scrollKeyOf(el);
    if (key) state.auto[key] = el.scrollTop;
  }
  const chat = dom.panel.querySelector('[data-scroll-key="chat"]');
  if (chat) {
    state.chatScroll = chat.scrollTop;
    state.chatPinned = chat.scrollHeight - chat.scrollTop - chat.clientHeight < 48; }
  return state; }
function restoreUiState(state) {
  const panel = dom.panel;
  if (!panel) return;
  if (state.focusKey) {
    const el = panel.querySelector(`[data-focus-key="${state.focusKey}"]`);
    if (el) {
      el.focus({ preventScroll: true });
      if (state.selection && typeof el.setSelectionRange === 'function') {
        try { el.setSelectionRange(state.selection[0], state.selection[1]); } catch { /* 忽略 */ } } } }
  panel.scrollTop = state.panelScroll;
  for (const [key, saved] of Object.entries(state.scrolls || {})) {
    const el = panel.querySelector(`[data-scroll-key="${key}"]`);
    if (!el || !saved) continue;
    if (key === 'chat') continue;  // 聊天另算（说了跟随到底）
    el.scrollTop = saved.top;
  }
  // 没有 data-scroll-key 的容器按 class+序号回填滚动位置
  if (state.auto) {
    for (const el of collectScrollEls(panel)) {
      if (el.dataset && el.dataset.scrollKey) continue;
      const key = scrollKeyOf(el);
      if (key && Object.prototype.hasOwnProperty.call(state.auto, key)) el.scrollTop = state.auto[key];
    }
  }
  const chat = panel.querySelector('[data-scroll-key="chat"]');
  if (chat) chat.scrollTop = state.chatPinned ? chat.scrollHeight : state.chatScroll; }

/* ---------- 7. 顶栏与提示 ---------- */
function renderTopbar() {
  if (!dom.topbar) return; const target = activeTarget(); const eng = currentEngagement(); const status = eng ? str(eng.status, 'idle') : '';
  const phaseLabel = eng ? (str(eng.phaseLabel) || labelOf(PHASES, eng.phase, '未知阶段')) : '未开始'; const progress = eng ? clamp01(eng.progress) : 0;
  const crumb = target ? [str(target.brand), str(target.model), str(target.version)].filter(Boolean).join(' · ') : '';
  dom.topbar.replaceChildren(
    div('topbar-left',
      h('button', {
        class: 'icon-btn nav-btn', dataset: { action: 'toggle-nav' },
        attrs: { type: 'button', 'aria-label': store.ui.navCollapsed ? '展开目标栏' : '收起目标栏',
          'aria-expanded': store.ui.navCollapsed ? 'false' : 'true' },
      }, icon('menu', 16)),
      h('button', {
        class: 'icon-btn drawer-btn', dataset: { action: 'toggle-drawer' },
        attrs: { type: 'button', 'aria-label': store.ui.drawer ? '关闭目标栏' : '打开目标栏', 'aria-expanded': store.ui.drawer ? 'true' : 'false' },
      }, icon('menu', 18)),
      div('brand', div('brand-icon', icon('brand', 22)),
        div('brand-text', span('brand-title', 'Oracle'), span('brand-sub', '神谕 · 漏洞分析编排台')))),
    div('topbar-target', span('crumb-label', target ? '当前目标' : '尚未建档'),
      span('crumb', crumb || '先在左侧新建分析目标')),
    div('topbar-right',
      topbarCostChip(eng),
      div('phase-wrap',
        div('phase-row', span('phase-name', phaseLabel),
          eng ? h('span', { class: `status tone-${toneOf(status)}` }, dot(toneOf(status), status === 'running' ? 'pulse' : ''),
            span('status-text', labelOf(STATUS_LABELS, status, status || '待启动'))) : null),
        h('div', {
          class: 'progress',
          attrs: { role: 'progressbar', 'aria-label': '阶段进度', 'aria-valuemin': '0', 'aria-valuemax': '100', 'aria-valuenow': String(Math.round(progress * 100)) },
        }, h('div', { class: 'progress-fill', style: { width: `${Math.round(progress * 100)}%` } }))),
      div('topbar-actions', manualAdvanceButton(), controlButton(status),
        h('button', {
          class: 'icon-btn', dataset: { action: 'toggle-theme' },
          attrs: { type: 'button', 'aria-label': store.ui.theme === 'dark' ? '切换为亮色主题' : '切换为暗色主题', title: '切换主题' },
        }, icon(store.ui.theme === 'dark' ? 'sun' : 'moon', 17)),
        h('button', { class: 'icon-btn', dataset: { action: 'open-settings' }, attrs: { type: 'button', 'aria-label': '设置', title: '设置' } }, icon('gear', 17))))); }
function topbarCostChip(eng) {
  if (!eng) return null;
  const m = eng.metrics || {};
  const cost = numOrNull(m.costCny);
  const costHour = numOrNull(m.costCnyLastHour);
  const tokens = numOrNull(m.tokens);
  const rate = numOrNull(m.tokensPerSec);
  if (cost === null && !tokens) return null;
  return h('div', {
    class: 'cost-chip',
    attrs: { title: `总花费 ¥${(cost || 0).toFixed(2)}（近 1 小时 ¥${(costHour || 0).toFixed(2)}）\n`
      + `累计 tokens ${fmtInt(m.tokensIn)} 入 / ${fmtInt(m.tokensOut)} 出\n`
      + `近 1 分钟吞吐 ${rate === null ? '—' : rate.toFixed(1)} tok/s` },
  }, span('cost-label', '总花费'),
    span('cost-value', cost === null ? '—' : `¥${cost.toFixed(2)}`),
    costHour !== null ? span('cost-tokens', `近1h ¥${costHour.toFixed(2)}`) : null,
    tokens ? span('cost-tokens', fmtTokens(tokens)) : null); }
function controlButton(status) {
  if (!store.engagementId) return null; let spec = null;
  if (status === 'running') spec = ['pause', '暂停', 'pause'];
  else if (status === 'paused') spec = ['resume', '继续', 'play'];
  else if (status === 'error') spec = ['resume', '重试', 'play'];
  else if (status !== 'done' && status !== 'completed') spec = ['start', '开始', 'play'];
  if (!spec) return null; const btn = actionBtn(`btn small${spec[0] === 'start' ? ' primary' : ''}`, spec[0], null,
    icon(spec[2], 13), span('btn-label', isBusy(spec[0]) ? '处理中…' : spec[1]));
  btn.disabled = isBusy('start') || isBusy('pause') || isBusy('resume'); return btn; }
function manualAdvanceButton() {
  const eng = currentEngagement();
  if (!eng || str(eng.mode) !== 'manual' || !hasEngagement()) return null;
  const busy = isBusy('phase.advance');
  const btn = actionBtn('btn small', 'phase.advance', null,
    icon('chevronRight', 13), span('btn-label', busy ? '推进中…' : '推进'));
  btn.title = 'manual 模式：推进到下一阶段';
  btn.disabled = busy;
  return btn;
}
function renderBanners() {
  if (!dom.banners) return; const items = [];
  if (store.ui.conn === 'reconnecting' && store.engagementId) {
    items.push(banner('warn', 'refresh', `实时连接中断，正在重连…（第 ${store.ui.reconnectAttempt} 次，最长 8 秒）`, { spin: true })); }
  if (store.ui.bootError) items.push(banner('danger', 'alert', store.ui.bootError, { retry: true }));
  if (store.ui.error) items.push(banner('danger', 'alert', store.ui.error.text, { dismiss: true }));
  const audit = store.view && store.view.workflowAudit;
  if (audit && audit.ok === false) items.push(banner('danger', 'alert',
    `工作流自检失败：${arr(audit.violations).map((item) => str(item.code)).join(' / ')}`));
  dom.banners.replaceChildren(...items);
  dom.banners.hidden = items.length === 0; }
function banner(tone, iconName, text, opts = {}) {
  const node = h('div', { class: `banner tone-${tone}`, attrs: { role: 'status' } },
    h('span', { class: 'banner-icon' }, icon(iconName, 14, opts.spin ? 'spin' : '')), span('banner-text', str(text)));
  if (opts.retry) node.append(actionBtn('btn small ghost banner-action', 'retry-boot', null, '重试'));
  if (opts.dismiss) node.append(h('button', {
    class: 'banner-close', dataset: { action: 'dismiss-error' }, attrs: { type: 'button', 'aria-label': '关闭提示' },
  }, icon('close', 13))); return node; }
let errorTimer = null;
function showError(message) {
  store.ui.error = { text: str(message, '发生未知错误'), at: Date.now() };
  render();
  clearTimeout(errorTimer);
  errorTimer = setTimeout(() => { store.ui.error = null; render(); }, 10000); }
let toastTimer = null;
function showToast(message, kind = '') {
  if (!dom.toast) return;
  dom.toast.replaceChildren(h('div', { class: `toast ${kind}`.trim(), text: str(message) }));
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { if (dom.toast) dom.toast.replaceChildren(); }, 3200); }

/* ---------- 8. 侧栏 ---------- */
function renderSidebar() {
  if (!dom.sidebar) return; const body = div('side-body');
  if (!store.targets.length) {
    body.append(div('side-empty', h('strong', { text: '还没有分析目标' }), '先建档（品牌必填），再创建任务。')); } else {
    const list = h('ul', { class: 'target-list' });
    for (const target of store.targets) list.append(h('li', {}, targetCard(target)));
    body.append(list); }
  const target = activeTarget();
  if (target) body.append(targetDetail(target), gateCard(target), metricCard(), engagementsSection(target));
  dom.sidebar.replaceChildren(
    div('side-head', span('side-title', '分析目标'), actionBtn('btn small ghost', 'new-target', null, icon('plus', 13), span('', '新建'))),
    body, div('side-foot', span('', `v${VERSION}`), span('', '离线 · 同源 API'))); }
function targetCard(target) {
  const id = str(target.id); const line = [str(target.model), str(target.version)].filter(Boolean).join(' · '); const count = arr(target.engagements).length; return h('button', {
    class: 'target-card', dataset: { action: 'select-target', arg: id },
    attrs: { type: 'button', 'aria-current': id === str(store.activeTargetId) ? 'true' : 'false' }, },
    div('target-brand', span('', str(target.brand, '未命名目标')), count ? badge(`${count} 任务`, 'muted') : null),
    line ? div('target-line', line) : null, target.notes ? div('target-line dim', truncate(target.notes, 32)) : null); }
function targetDetail(target) {
  const summary = target.artifactSummary && typeof target.artifactSummary === 'object' ? target.artifactSummary : {}; const card = div('panel-card',
    div('card-head', span('card-title', '目标详情'), target.createdAt ? span('card-sub', fmtTime(target.createdAt)) : null),
    kvGrid([
      ['型号', str(target.model) || '—'], ['版本', str(target.version) || '—'],
      target.notes ? ['备注', str(target.notes)] : null, target.artifactsDir ? ['制品', str(target.artifactsDir), true] : null,
      target.binaryPath ? ['二进制', str(target.binaryPath), true] : null,])); const artifacts = div('artifact-row');
  for (const [key, label] of [['files', '文件'], ['nvd', 'NVD'], ['fofa', 'FOFA'], ['sourceDirs', '源码'], ['firmware', '固件']]) {
    const n = numOrNull(summary[key]);
    artifacts.append(h('span', { class: 'artifact' }, label, h('b', { text: n === null ? '—' : String(n) }))); }
  card.append(artifacts); return card; }
function gateCard(target) {
  const view = store.view; const card = div('panel-card', div('card-head', span('card-title', '关卡'), span('card-sub', view ? 'G0–G5' : '创建任务后开始'))); const list = div('gate-list');
  for (const gate of mergedGates(view)) {
    const gateStatus = str(gate.status, 'pending'); const tone = toneOf(gateStatus);
    const glyph = gateStatus === 'pass' ? 'check' : gateStatus === 'fail' ? 'close' : gateStatus === 'forced' ? 'shieldcheck' : 'clock';
    const right = div('gate-right', span(`gate-status tone-${tone}`, labelOf(GATE_STATUS, gateStatus, gateStatus)));
    if (target && view && (gateStatus === 'pending' || gateStatus === 'fail')) right.append(actionBtn('gate-force', 'gate-force', str(gate.id), '放行'));
    list.append(div('gate',
      h('span', { class: `gate-icon tone-${tone}` }, icon(glyph, 13)),
      div('gate-main', div('gate-name', `${str(gate.id)} ${str(gate.name)}`), gate.detail ? div('gate-detail', str(gate.detail)) : null), right)); }
  card.append(list); return card; }
function metricValues(m, view) {
  return {
    tasks: m.tasksTotal ? `${fmtInt(m.tasksDone)}/${fmtInt(m.tasksTotal)}` : '—',
    chains: fmtInt(m.chains), verified: fmtInt(m.chainsVerified), cves: fmtInt(m.cves),
    kev: fmtInt(m.kev),
    codeCoverage: fmtPct(m.coverageDetail && m.coverageDetail.code ? m.coverageDetail.code.ratio : m.coverage),
    libcCoverage: fmtPct(m.coverageDetail && m.coverageDetail.libc ? m.coverageDetail.libc.ratio : null),
    functions: m.coverageDetail && m.coverageDetail.code
      ? `${fmtInt(m.coverageDetail.code.analyzed + m.coverageDetail.libc.analyzed)}/${fmtInt(m.coverageDetail.code.total + m.coverageDetail.libc.total)}`
      : '—',
    agents: `${fmtInt(m.agentsActive)}/${fmtInt(m.agentsTotal)}`,
    average: fmtScore(view ? view.scores.average : null),
  };
}
function metricCard() {
  const view = store.view; const m = view ? view.engagement.metrics : DEFAULT_METRICS;
  const values = metricValues(m, view); const items = [
    ['tasks', '任务'], ['chains', '链路'], ['verified', '已验证'], ['cves', 'CVE'],
    ['kev', 'KEV'], ['codeCoverage', '代码覆盖'], ['libcCoverage', 'libc 覆盖'],
    ['functions', '函数'], ['agents', 'Agent'], ['average', '均分']]; const grid = div('metrics');
  for (const [key, label] of items) grid.append(h('div', { class: 'metric', dataset: { metric: key } },
    span('metric-k', label), span('metric-v', values[key])));
  const supers = view && view.coverageSupervisor;
  const hint = supers ? span('coverage-hint',
    `传播链 ${fmtInt(supers.taintComplete)}/${fmtInt(supers.taintTotal)} · 监督 ${str(supers.verdict)}`) : null;
  return div('panel-card', div('card-head', span('card-title', '指标')), grid, hint); }
function updateMetrics(payload) {
  if (!store.view || !payload || typeof payload !== 'object') return;
  const metrics = Object.assign({}, store.view.engagement.metrics, payload);
  store.view.engagement.metrics = metrics;
  const values = metricValues(metrics, store.view);
  for (const node of document.querySelectorAll('[data-metric]')) {
    const key = str(node.dataset.metric); const target = node.querySelector('.metric-v');
    if (target && Object.prototype.hasOwnProperty.call(values, key)) target.textContent = values[key]; }
  const rate = numOrNull(metrics.tokensPerSec);
  const usage = {
    turns: fmtInt(metrics.turns), steps: fmtInt(metrics.steps),
    rate: rate === null ? '—' : rate.toFixed(1), tokens: fmtTokens(metrics.tokens),
  };
  for (const node of document.querySelectorAll('[data-usage]')) {
    const key = str(node.dataset.usage); const target = node.querySelector('.usage-v');
    if (target && Object.prototype.hasOwnProperty.call(usage, key)) target.textContent = usage[key]; }
  const elapsed = document.querySelector('.usage-elapsed');
  if (elapsed && numOrNull(metrics.elapsedMs)) elapsed.textContent = `累计 ${fmtDurationMs(metrics.elapsedMs)}`; }
function engagementsSection(target) {
  const list = engagementList(target); const section = div('side-section', div('side-section-head', span('side-section-title', '任务'), span('card-sub', `${list.length} 个`)));
  const box = div('eng-list');
  if (!list.length) box.append(div('side-empty', '该目标还没有任务。'));
  for (const item of list) {
    const id = str(item.id);
    box.append(h('button', {
      class: 'eng', dataset: { action: 'open-engagement', arg: id },
      attrs: { type: 'button', 'aria-current': id === str(store.engagementId) ? 'true' : 'false' },
    }, dot(toneOf(item.status)),
      div('eng-main', span('eng-id', id || '未知任务'),
        span('eng-phase', `${labelOf(PHASES, item.phase, str(item.phase) || '—')} · ${labelOf(STATUS_LABELS, item.status, str(item.status) || '未知')}`)),
      span('eng-time', fmtTime(item.createdAt)))); }
  section.append(box, actionBtn('side-add', 'new-engagement', null, icon('plus', 12), span('', '新建任务'))); return section; }

/* ---------- 9. Tabs 与面板 ---------- */
function renderTabs() {
  if (!dom.tabs) return; const counts = {};
  if (store.view) {
    counts.workflow = arr(store.view.tasks).filter((t) => ['queued', 'running', 'blocked'].includes(str(t.status))).length;
    counts.ledger = arr(store.view.chains).length;
    counts.audit = arr(store.view.audits).length; }
  dom.tabs.replaceChildren(...TABS.map((tab) => {
    const selected = store.ui.tab === tab.id; const node = h('button', {
      class: 'tab', dataset: { action: 'tab', arg: tab.id },
      attrs: { type: 'button', role: 'tab', id: `tab-${tab.id}`, 'aria-selected': selected ? 'true' : 'false', 'aria-controls': 'panel', tabindex: selected ? '0' : '-1' },
    }, icon(tab.icon, 15), span('', tab.label));
    if (counts[tab.id]) node.append(span('tab-count', String(counts[tab.id]))); return node; }));
  dom.panel.setAttribute('aria-labelledby', `tab-${store.ui.tab}`); }
function renderPanel() {
  if (!dom.panel) return; const tab = store.ui.tab;
  dom.panel.dataset.tab = tab;
  // 每个 tab 各自缓存一份 DOM：切回来时直接复用，不用整棵重建。
  // 只有该 tab 的签名变了才重画（签名里已经包含滚动/筛选/代码选择等状态）。
  const cache = store.ui.panelCache || (store.ui.panelCache = {});
  const sig = lastSignature || '';
  const hit = cache[tab];
  if (!store.ui.panelBypass && hit && hit.sig === sig && hit.node && hit.node.parentNode == null) {
    dom.panel.replaceChildren(hit.node);
    return; }
  let content;
  if (tab === 'commander') content = renderCommander();
  else if (!store.view) content = renderNoEngagement();
  else if (tab === 'workflow') content = renderWorkflow();
  else if (tab === 'ledger') content = renderLedger();
  else if (tab === 'panorama') content = renderPanoramaView();
  else if (tab === 'scorecard') content = renderScorecard();
  else if (tab === 'audit') content = renderAuditView();
  else if (tab === 'oversight') content = renderOversightView();
  else if (tab === 'code') content = renderCodeView();
  else if (tab === 'tree') content = renderTreeView();
  else content = renderReportView();
  cache[tab] = { sig, node: content };
  dom.panel.replaceChildren(content); }
function panoramaState() {
  if (!store.panorama) store.panorama = {
    kind: 'binary', query: '', files: [], counts: {}, total: 0, productTotal: 0,
    artifactTotal: 0, limit: 150,
    loaded: false, loading: false, openPath: '', content: null, error: '', mode: 'c' };
  return store.panorama; }

function loadPanorama(force = false) {
  const state = panoramaState(); const eid = codeEid();
  if (!eid) return;
  if (state.loading) return;
  if (state.loaded && !force) return;
  state.loading = true;
  const q = new URLSearchParams({ kind: state.kind === 'all' ? '' : state.kind, q: state.query,
    limit: String(state.limit || 400) });
  api(`/api/engagements/${eid}/files?${q.toString()}`, { timeout: 40000 })
    .then((data) => {
      state.files = arr(data.files); state.counts = data.counts || {};
      state.total = numOrNull(data.total) || 0;
      state.productTotal = numOrNull(data.productTotal) || 0;
      state.artifactTotal = numOrNull(data.artifactTotal) || 0;
      state.loaded = true; state.error = '';
    })
    .catch((error) => { state.error = error.message || '加载失败'; })
    .finally(() => { state.loading = false; store.ui.forceRender = true; render(); }); }

function openProjectFile(path) {
  const state = panoramaState(); const eid = codeEid();
  if (!eid || !path) return;
  state.openPath = path; state.content = null; state.error = ''; store.ui.forceRender = true; render();
  api(`/api/engagements/${eid}/file?path=${encodeURIComponent(path)}`, { timeout: 60000 })
    .then((data) => { state.content = data; })
    .catch((error) => { state.error = error.message || '读取失败'; })
    .finally(() => { store.ui.forceRender = true; render(); }); }

function renderPanoramaView() {
  const state = panoramaState();
  if (!state.loaded && !state.loading) loadPanorama();
  const wrap = div('view panorama-view');
  wrap.append(viewHead('全景图', state.productTotal
    ? `${fmtInt(state.productTotal)} 个分析对象 · ${fmtInt(state.artifactTotal)} 个分析产物（我们自己的脚本/解包中间文件）· 点开任意文件查看内容`
    : `${fmtInt(state.total)} 个文件 · 点开任意文件查看内容`));
  // 分类筛选 + 搜索
  const chips = div('panorama-filters');
  const kinds = [['binary', '二进制'], ['source', '源码'], ['config', '配置'],
    ['script', '脚本'], ['data', '数据'], ['all', '全部']];
  for (const [id, label] of kinds) {
    const count = id === 'all' ? state.total : (numOrNull(state.counts[id]) || 0);
    chips.append(actionBtn(`pano-chip${state.kind === id ? ' active' : ''}`, 'pano-kind', id,
      span('', label), count ? span('pano-count', fmtInt(count)) : null));
  }
  wrap.append(chips);
  const search = h('input', { class: 'select pano-search', attrs: {
    type: 'search', placeholder: '按路径搜索，如 libumsg / www / .so' },
    dataset: { input: 'pano-search' }, value: state.query });
  wrap.append(search);
  if (state.error) wrap.append(div('code-note tone-danger', state.error));

  const body = div('panorama-body');
  const list = div('pano-list');
  if (state.loading && !state.files.length) list.append(div('code-note', '正在读取文件清单…'));
  else if (!state.files.length) {
    list.append(div('code-note', state.total ? '该筛选下没有文件' : '还没有全景图：先跑一次项目普查。')); }
  else {
    for (const item of state.files) {
      const active = state.openPath === str(item.path);
      const row = actionBtn(`pano-row${active ? ' active' : ''}`, 'pano-open', str(item.path),
        span(`pano-kind tone-${str(item.kind)}`, str(item.kind)),
        span('pano-path mono', str(item.path).replace(/^firmware\//, '')),
        item.product === false ? span('pano-artifact', '分析产物') : null,
        span('pano-size', fmtBytes(item.size)),
        item.archived ? span('pano-archived', `IDA ${fmtInt(item.functions)}`) : null);
      list.append(row); }
    if (state.files.length && state.files.length < state.total) {
      list.append(actionBtn('btn ghost pano-more', 'pano-more', null,
        span('', `加载更多（已显示 ${fmtInt(state.files.length)} / ${fmtInt(state.total)}）`)));
    }
  }
  const viewer = div('pano-viewer');
  if (!state.openPath) {
    viewer.append(div('code-note', '左边点一个文件，这里显示内容。二进制会显示 IDA 归档结果。')); }
  else if (!state.content) viewer.append(div('code-note', `正在读取 ${str(state.openPath)} …`));
  else {
    const data = state.content;
    viewer.append(div('pano-viewer-head',
      span('mono pano-viewer-path', str(data.path)),
      span('pano-viewer-kind', data.kind === 'binary'
        ? (data.archived ? 'IDA 归档' : '二进制 · 未归档') : '文本'),
      data.truncated ? span('pano-viewer-note', '已截断') : null));
    if (str(data.note)) viewer.append(div('pano-viewer-note', str(data.note)));
    if (data.summary && data.archived) {
      const s = data.summary;
      viewer.append(div('pano-summary',
        span('', `函数 ${fmtInt(s.functions)}`),
        span('', `有伪代码 ${fmtInt(s.with_pseudocode)}`),
        span('', `导入 ${fmtInt(s.imports)}`),
        span('', `危险调用 ${fmtInt(s.dangerous)}`),
        span('', `${str(s.arch)}/${str(s.bits)} 位`)));
    }
    const hasAsm = str(data.asm).length > 0;
    if (hasAsm) {
      // 同一个二进制两种读法：先看伪代码，拿不准再切汇编核对。
      viewer.append(segmented([{ id: 'c', label: 'C 伪代码' }, { id: 'asm', label: '汇编' }],
        state.mode, 'pano-mode'));
    }
    // 一次塞 40 万字符进 <pre>，浏览器排版要好几秒、滚动直接卡死。
    // 默认只渲染前 4 万字符，要看全的再点“展开全部”。
    const full = str(hasAsm && state.mode === 'asm' ? data.asm : data.text,
      '（本文件没有可显示的文本内容）');
    const cap = state.fullText ? 400000 : 40000;
    const shown = full.slice(0, cap);
    const pre = h('pre', { class: 'pano-code' });
    pre.textContent = shown;
    viewer.append(pre);
    if (full.length > shown.length) {
      viewer.append(div('pano-more-row',
        span('pano-trunc', `内容较长，已显示前 ${fmtInt(shown.length)} / ${fmtInt(full.length)} 字符`),
        actionBtn('btn ghost', 'pano-full', null, span('', '展开全部（可能变慢）'))));
    }
  }
  body.append(list, viewer);
  wrap.append(body);
  return wrap; }

function fmtBytes(size) {
  const n = numOrNull(size) || 0;
  if (n >= 1024 * 1024) return `${(n / 1024 / 1024).toFixed(1)} MB`;
  if (n >= 1024) return `${Math.round(n / 1024)} KB`;
  return `${n} B`; }
function emptyState({ iconName = 'radar', title, text = '', extra = null, actions = [] } = {}) {
  return div('empty-state', div('empty-icon', icon(iconName, 24)),
    title ? h('h2', { class: 'empty-title', text: title }) : null,
    text ? h('p', { class: 'empty-text', text }) : null, extra,
    actions.length ? div('empty-actions', ...actions) : null); }
function renderNoEngagement() {
  const target = activeTarget(); return div('view', emptyState({
    iconName: 'radar', title: target ? '还没有任务' : '还没有分析目标',
    text: target
      ? `目标「${str(target.brand, '未命名')}」已建档。创建一次任务并选择 auto（自动推进）或 manual（每阶段确认）模式，即可开始侦察。`
      : '先建立一个分析目标（品牌必填，型号/版本建议填写），再创建任务开始侦察与分析。',
    actions: [target
      ? actionBtn('btn primary', 'new-engagement', null, icon('plus', 14), span('', '新建任务'))
      : actionBtn('btn primary', 'new-target', null, icon('plus', 14), span('', '新建分析目标'))], })); }
function viewHead(title, sub, ...tools) {
  return div('view-head', div('', h('h2', { class: 'view-title', text: title }), sub ? h('p', { class: 'view-sub', text: sub }) : null),
    tools.length ? div('view-tools', ...tools) : null); }
function segmented(items, current, action) {
  const box = div('segmented');
  for (const item of items) {
    const btn = actionBtn('', action, item.id, item.label);
    btn.setAttribute('aria-pressed', String(item.id) === String(current) ? 'true' : 'false');
    box.append(btn); }
  return box; }

/* ---------- 10. 指挥官 ---------- */
function phaseStepper() {
  const eng = (store.view && store.view.engagement) || {};
  const order = ['intake', 'recon', 'marking', 'analysis', 'judging', 'audit', 'reporting', 'done'];
  const idx = numOrNull(eng.phaseIndex);
  const box = div('phase-stepper');
  order.forEach((phase, i) => {
    const state = idx === null ? 'todo' : (i < idx ? 'done' : (i === idx ? 'active' : 'todo'));
    box.append(span(`phase-step ${state}`, PHASES[phase] || phase));
    if (i < order.length - 1) box.append(span('phase-sep', '›'));
  });
  return box;
}

function recentFindings() {
  const findings = arr(store.view && store.view.findings).slice(0, 4);
  if (!findings.length) return null;
  const box = div('recent-findings', span('flow-title', '最近产出'));
  for (const item of findings) {
    box.append(div('rf-row',
      span('rf-kind', str(item.kind, 'finding')),
      span('rf-title', truncate(str(item.title, '（无标题）'), 78))));
  }
  return box;
}

function panoramaStrip() {
  // 指挥官页的全景图卡片：先看全貌，再决定从哪个文件下手。
  const pano = (store.view && store.view.panorama) || {};
  const total = numOrNull(pano.total) || 0;
  const counts = pano.counts || {};
  const box = div('pano-strip');
  const head = div('pano-strip-head',
    span('pano-strip-title', '项目全景图'),
    span('pano-strip-sum', total
      ? `${fmtInt(total)} 个文件 · 已归档 ${fmtInt(pano.archived || 0)} 个二进制`
      : '还没有全景图'));
  box.append(head);
  if (!total) {
    box.append(div('pano-strip-empty', '先跑一次项目普查，把制品里的文件清点分类。'));
    return box;
  }
  const rows = div('pano-strip-counts');
  for (const [id, label] of [['binary', '二进制'], ['source', '源码'], ['config', '配置'],
    ['script', '脚本'], ['data', '数据']]) {
    const n = numOrNull(counts[id]) || 0;
    if (!n) continue;
    rows.append(span('pano-strip-chip', `${label} ${fmtInt(n)}`));
  }
  rows.append(actionBtn('pano-strip-link', 'tab', 'panorama', span('', '打开文件列表 ›')));
  box.append(rows);
  return box; }

function renderCommander() {
  // 指挥官页：状态条 + 目标 + 阶段 + 全景图 + 代码覆盖率 + 最新发现 + 任务流 + 输入框。
  // 动作流（方块/箭头）已废弃——信息密度低、看不懂，改成覆盖率和发现列表。
  const wrap = div('commander');
  const main = div('commander-main',
    store.view ? usageStrip() : null,
    store.view ? goalStrip() : null,
    store.view ? phaseStepper() : null,
    div('commander-scroll',
      store.view ? panoramaStrip() : null,
      store.view ? coveragePanel() : commanderWelcome(),
      store.view ? recentFindings() : null));
  const stream = store.view ? taskStreamPanel() : null;
  wrap.append(div('commander-body', main, stream), composerNode());
  return wrap;
}

function coveragePanel() {
  // 各文件代码覆盖率：发现一个算一个，按覆盖率升序（最差的先看）
  const rows = arr((store.view && store.view.coverage) || []);
  const box = div('coverage-panel');
  const scored = rows.filter((row) => numOrNull(row.total) > 0);
  const avg = scored.length
    ? scored.reduce((sum, row) => sum + (numOrNull(row.pct) || 0), 0) / scored.length : 0;
  box.append(div('coverage-head',
    span('coverage-title', '代码覆盖率'),
    span('coverage-summary',
      rows.length ? `${rows.length} 个文件 · 平均 ${avg.toFixed(1)}%` : '还没有登记文件')));
  if (!rows.length) {
    box.append(div('coverage-empty', '分析开始后，每个被发现的文件都会在这里显示覆盖率。'));
    return box;
  }
  const list = div('coverage-list');
  for (const row of rows.slice(0, 14)) {
    const pct = clamp01((numOrNull(row.pct) || 0) / 100) * 100;
    const tone = pct >= 60 ? 'ok' : pct >= 25 ? 'warn' : 'danger';
    const item = div('coverage-row',
      div('coverage-name',
        row.inScope ? span('coverage-scope', '在射程') : null,
        span('mono', str(row.file, '?').split('/').pop() || '?'),
        span('coverage-dims',
          `${fmtInt(row.done)} / ${fmtInt(row.total)} 函数已判定`
          + (numOrNull(row.deep) ? ` · 深分析 ${fmtInt(row.deep)}` : '')),
        span('coverage-pct', `${(numOrNull(row.pct) || 0).toFixed(1)}%`)),
      div(`coverage-bar tone-${tone}`, h('div', { class: 'coverage-fill', style: { width: `${pct}%` } })));
    if (str(row.file)) item.title = str(row.file);
    list.append(item);
  }
  box.append(list);
  if (rows.length > 14) box.append(div('coverage-more', `另有 ${rows.length - 14} 个文件…`));
  return box;
}

function commanderFlowCached(messages) {
  // 只在"动作条数或最后一条 id 变化"时重建 DOM，避免每次 SSE 刷新都重排整块。
  const list = arr(messages).filter((m) => str(m.role) === 'commander'
    && (arr(m.meta && m.meta.actions).length || (m.meta && m.meta.effects)));
  const engagement = (store.view && store.view.engagement) || {};
  const sig = `${list.length}:${list.length ? str(list[list.length - 1].id || list[list.length - 1].at) : ''}`
    + `:${str(engagement.phase)}:${str(engagement.status)}`;
  const cache = store.ui.flowCache;
  if (cache && cache.sig === sig) return cache.node;
  const node = commanderFlow(messages);
  store.ui.flowCache = { sig, node };
  return node;
}
function taskStreamPanel() {
  const view = store.view; const tasks = arr(view && view.tasks);
  const active = tasks.filter((task) => ['running', 'queued'].includes(str(task.status)));
  const recent = tasks.slice().sort((a, b) =>
    (Date.parse(str(b.updatedAt || b.startedAt)) || 0) - (Date.parse(str(a.updatedAt || a.startedAt)) || 0)).slice(0, 12);
  const panel = div('live-stream');
  panel.append(div('live-stream-head',
    span('live-stream-title', '任务流'),
    span('live-stream-count', `${fmtInt(active.length)} 在办 / ${fmtInt(tasks.length)} 总`)));
  if (!recent.length) panel.append(div('live-empty', '还没有任务。'));
  for (const task of recent) {
    const status = str(task.status, 'queued');
    panel.append(div(`live-task tone-${toneOf(status)}`,
      dot(toneOf(status), status === 'running' ? 'pulse' : ''),
      div('live-task-main',
        div('live-task-title', truncate(str(task.title, '未命名任务'), 42)),
        div('live-task-meta', `${str(task.agentName, '—')} · ${labelOf(TASK_STATUS, status, status)}`)))); }
  return panel; }
function fmtTokens(value) {
  const n = numOrNull(value);
  if (n === null) return '—';
  if (n >= 1e6) return `${(n / 1e6).toFixed(1)}M`;
  if (n >= 1e3) return `${(n / 1e3).toFixed(1)}k`;
  return String(Math.round(n)); }
function goalStrip() {
  const goals = arr(store.view && store.view.goals);
  if (!goals.length) return null;
  const tone = { covered: 'ok', candidate: 'warn', historical: 'muted', missing: 'danger' };
  const box = div('goal-strip', span('goal-strip-title', '九类目标'));
  for (const goal of goals) {
    box.append(h('span', {
      class: `goal-chip tone-${tone[str(goal.status)] || 'muted'}`,
      title: `${goal.title}：${goal.covers}（${str(goal.status)}）`,
      text: `#${goal.id} ${truncate(str(goal.title), 8)}` })); }
  return box; }
function usageStrip() {
  const m = (store.view && store.view.engagement.metrics) || DEFAULT_METRICS;
  const rate = numOrNull(m.tokensPerSec);
  const cost = numOrNull(m.costCny);
  const costHour = numOrNull(m.costCnyLastHour);
  const lastMin = numOrNull(m.tokensLastMin);
  const items = [
    ['turns', '轮', fmtInt(m.turns)],
    ['steps', '步', fmtInt(m.steps)],
    ['rate', '近1分钟 tok/s', rate === null ? '—' : rate.toFixed(1)],
    ['tokens', '累计 tokens', fmtTokens(m.tokens)],
    ['cost', '总花费', cost === null ? '—' : `¥${cost.toFixed(2)}`],
    ['costHour', '近1小时', costHour === null ? '—' : `¥${costHour.toFixed(2)}`],
  ];
  const strip = div('usage-strip', span('usage-title', '本次任务'),
    ...items.map(([key, label, value]) => h('div', {
      class: 'usage-item', dataset: { usage: key },
      attrs: { title: key === 'rate'
        ? `近 1 分钟吞吐：${fmtInt(lastMin || 0)} tokens / 60 秒（滚动统计，不是全程平均）`
        : '' },
    }, span('usage-k', label), span('usage-v', value))));
  const total = numOrNull(m.elapsedMs);
  if (total) strip.append(span('usage-elapsed', `累计 ${fmtDurationMs(total)}`));
  return strip; }
function roleList() {
  const list = div('role-list');
  for (const [name, text] of ROLES) list.append(div('role-item', span('role-name', name), span('', text))); return list; }
function commanderWelcome() {
  const target = activeTarget(); return emptyState({
    iconName: 'radar', title: target ? '等待第一场任务' : '先建立一个分析目标',
    text: target
      ? '任务按「侦察 → 标记 → 分析 → 评审 → 审计 → 成文」推进。创建后可以在这里用自然语言调整优先级。'
      : 'Oracle 围绕目标组织侦察与分析。建档后即可创建任务。',
    extra: roleList(),
    actions: [target
      ? actionBtn('btn primary', 'new-engagement', null, icon('plus', 14), span('', '新建任务'))
      : actionBtn('btn primary', 'new-target', null, icon('plus', 14), span('', '新建分析目标'))], }); }
function commanderIdle() {
  const examples = div('example-list');
  for (const text of EXAMPLES) examples.append(h('div', { class: 'example', text })); return emptyState({
    iconName: 'chat', title: '指挥官已就位',
    text: '下达指令，或点击下方快捷指令。所有消息都会写入任务审计。',
    extra: div('', roleList(), examples), }); }
function messageNode(message) {
  const role = str(message.role, 'system'); const text = str(message.text);
  if (role === 'user') {
    return div('msg user', div('msg-body', div('msg-head', span('msg-time', fmtTime(message.at))), div('bubble', text))); }
  if (role === 'commander') {
    const body = div('msg-body',
      div('msg-head', span('msg-name', str(message.agentName, 'commander')), span('msg-time', fmtTime(message.at))),
      div('bubble', text)); const actions = message.meta && Array.isArray(message.meta.actions) ? message.meta.actions : [];
    if (actions.length) body.append(div('msg-actions', ...actions.map((item) => {
      const label = typeof item === 'string' ? item : str(item && (item.label || item.text || item.action)); return label ? span('mini-chip', label) : null; })));
    return div('msg commander', div('avatar', 'C'), body); }
  return div('msg system', span('msg-time', fmtClock(message.at)), span('msg-text', text)); }
function composerNode() {
  const enabled = hasEngagement(); const sending = store.ui.sending; const chips = div('chips');
  const intents = store.view ? arr(store.view.intents) : [];
  for (const item of intents) {
    const action = str(item.action); if (!action) continue;
    const busy = isBusy(action);
    const chip = actionBtn('chip', 'intent', action, busy ? '处理中…' : str(item.label, action));
    chip.disabled = !enabled || busy || sending;
    chip.title = str(item.why, '') || `执行 ${action}`;
    chip.dataset.tone = str(item.tone, 'accent');
    chips.append(chip); }
  if (!intents.length && store.view) chips.append(span('chips-empty', '当前没有待执行的意图'));
  const sendBtn = actionBtn('btn primary send-btn', 'send-message', null, icon('send', 14), span('', sending ? '指挥中…' : '发送'));
  const canSend = () => enabled && !store.ui.sending && str(store.ui.draft).trim() !== '';
  sendBtn.disabled = !canSend(); const textarea = h('textarea', {
    class: 'composer-input', dataset: { focusKey: 'composer' },
    attrs: { rows: '2', spellcheck: 'false', 'aria-label': '指挥官指令输入', placeholder: enabled ? '下达指令，例如：优先看未授权的路径穿越…' : '先新建任务，才能下达指令' }, });
  textarea.value = store.ui.draft;
  textarea.disabled = !enabled || sending;
  textarea.addEventListener('input', () => { store.ui.draft = textarea.value; sendBtn.disabled = !canSend(); });
  textarea.addEventListener('keydown', (event) => {
    if (event.key === 'Enter' && !event.shiftKey && !event.isComposing) { event.preventDefault(); sendMessage(); } }); return div('composer-wrap', chips,
    div('composer', textarea, sendBtn),
    div('composer-hint', span('', 'Enter 发送 · Shift+Enter 换行'),
      enabled ? span('', `任务 ${str(store.engagementId)}`) : span('', '尚未创建任务'))); }

/* ---------- 11. 工作流 ---------- */
function filterTasks(tasks) {
  const filter = store.ui.wfFilter; return tasks.filter((task) => {
    const status = str(task.status); return filter === 'focus' ? status === 'blocked' || status === 'failed' : filter === 'done' ? status === 'done' : true; }); }
function commanderFlow(messages) {
  // 指挥官"做了什么"用方块+箭头展示：指令 → 动作 → 产出，不塞进对话框。
  const all = arr(messages);
  const events = [];
  for (let i = 0; i < all.length; i += 1) {
    const msg = all[i];
    if (str(msg.role) !== 'commander') continue;
    const meta = msg.meta || {};
    if (!arr(meta.actions).length && !meta.effects) continue;
    let instruction = '';
    for (let j = i - 1; j >= 0; j -= 1) {
      if (str(all[j].role) === 'user') { instruction = str(all[j].text, ''); break; }
    }
    events.push({ instruction, meta });
  }
  if (!events.length) return null;

  const engagement = (store.view && store.view.engagement) || {};
  const wrap = div('flow-block',
    div('flow-head', span('flow-title', '指挥官动作流'),
      span('flow-chip', `${PHASES[str(engagement.phase)] || str(engagement.phase, '—')} · ${STATUS_LABELS[str(engagement.status)] || str(engagement.status, '—')}`),
      span('card-sub', `最近 ${events.length > 6 ? 6 : events.length} 条 · 方块＝动作，箭头＝产出（引擎实录）`)));
  for (const event of events.slice(-6).reverse()) {
    const meta = event.meta; const effects = meta.effects || {};
    const acts = arr(meta.actions).map((a) => (typeof a === 'string' ? a : str(a && a.action))).filter(Boolean);
    const row = div('flow-row');

    const rawInstruction = event.instruction;
    const qmarks = (rawInstruction.match(/\?/g) || []).length;
    const garbled = qmarks >= 3 && qmarks > rawInstruction.length * 0.2;
    const instruction = garbled ? '（历史指令编码异常）' : rawInstruction;
    const input = div('flow-node flow-input',
      span('flow-label', '指令'), span('flow-text', instruction.slice(0, 46) || '（无指令文本）'));
    row.append(input, flowArrow());

    const action = div('flow-node flow-action', span('flow-label', '动作'));
    if (acts.length) acts.forEach((name) => action.append(span('flow-chip', name)));
    else action.append(span('flow-text dim', '仅回复'));
    row.append(action);

    const bits = [];
    if (effects.newTaskCount) bits.push(span('flow-chip ok', `+${effects.newTaskCount} 任务`));
    for (const [kind, count] of Object.entries(effects.newTasks || {}).slice(0, 3)) {
      bits.push(span('flow-chip', `${kind}×${count}`));
    }
    if (effects.phaseFrom && effects.phaseTo && effects.phaseFrom !== effects.phaseTo) {
      bits.push(span('flow-chip warn', `${PHASES[effects.phaseFrom] || effects.phaseFrom}→${PHASES[effects.phaseTo] || effects.phaseTo}`));
    }
    if (effects.statusFrom && effects.statusTo && effects.statusFrom !== effects.statusTo) {
      bits.push(span('flow-chip warn', `${STATUS_LABELS[effects.statusFrom] || effects.statusFrom}→${STATUS_LABELS[effects.statusTo] || effects.statusTo}`));
    }
    if (bits.length) {
      row.append(flowArrow());
      row.append(div('flow-node flow-result', span('flow-label', '产出'), ...bits));
    }
    wrap.append(row);
  }
  return wrap;
}

function flowArrow() { return span('flow-arrow', '→'); }

function renderWorkflow() {
  const agents = arr(store.view.agents); const tasks = arr(store.view.tasks); const filtered = filterTasks(tasks);
  // 出现/消失动画：新任务滑入；刚完成的任务在上方闪一下再淡出（不靠刷新）。
  const seen = store.ui.taskSeen || (store.ui.taskSeen = new Set());
  const doneSeen = store.ui.doneSeen || (store.ui.doneSeen = new Set());
  const flash = (store.ui.flashDone || (store.ui.flashDone = []));
  for (const task of tasks) {
    const id = str(task.id);
    if (str(task.status) === 'done' && !doneSeen.has(id)) {
      doneSeen.add(id);
      flash.push({ id, title: str(task.title, '任务完成'), at: Date.now() });
    }
  }
  store.ui.flashDone = flash.filter((item) => Date.now() - item.at < 5200).slice(-6);
  const wrap = div('view', viewHead('工作流', `${agents.length} 个 agent · ${tasks.length} 个任务`));
  if (store.ui.flashDone.length) {
    const strip = div('flash-strip');
    for (const item of store.ui.flashDone) {
      strip.append(div('flash-done', span('flash-dot'), span('flash-title', truncate(item.title, 46))));
    }
    wrap.append(strip);
  }
  wrap.append(div('toolbar', segmented(WF_FILTERS, store.ui.wfFilter, 'wf-filter'),
    span('toolbar-spacer'), span('card-sub', `显示 ${filtered.length} / ${tasks.length}`))); const lanes = div('lanes');
  for (const role of ROLE_ORDER) lanes.append(agentLane(role, agents.filter((agent) => str(agent.role) === role), tasks));
  const others = agents.filter((agent) => !ROLE_ORDER.includes(str(agent.role)));
  if (others.length) lanes.append(agentLane('commander', others, tasks, '其他'));
  wrap.append(lanes); const groups = div('task-groups'); let shown = 0;
  for (const group of TASK_GROUPS) {
    const list = filtered.filter((task) => str(task.status) === group.id);
    if (!list.length) continue;
    shown += list.length; const box = div('task-group', div('group-head', span('', group.label), span('group-count', String(list.length)), span('line')));
    for (const task of list) box.append(taskNode(task));
    groups.append(box); }
  if (!shown) {
    groups.append(emptyState({
      iconName: tasks.length ? 'grid' : 'radar', title: tasks.length ? '当前筛选下没有任务' : '还没有任务',
      text: tasks.length ? '换个筛选条件看看。' : '创建任务后点「开始侦察」派发第一批任务。',
      actions: tasks.length ? [actionBtn('btn small', 'wf-filter', 'all', '查看全部')] : [], })); }
  wrap.append(groups); return wrap; }
function agentLane(role, list, tasks, labelOverride) {  const working = list.filter((agent) => str(agent.status) === 'working').length;
  const doneCount = list.filter((agent) => str(agent.status) === 'done').length;
  store.ui.expandedLanes = store.ui.expandedLanes || new Set();
  const laneKey = `${role}:${labelOverride || ''}`;
  const expanded = store.ui.expandedLanes.has(laneKey);
  const active = list.length - doneCount;
  const idle = Math.max(0, active - working);
  const summary = list.length
    ? `${working} 工作中${idle ? ` · ${idle} 待命` : ''}${doneCount ? ` · ${doneCount} 完成` : ''}`
    : '暂无 agent';
  const lane = div(`lane${expanded ? ' lane-open' : ''}`, div('lane-head',
    span('lane-name', span(`lane-dot tone-${ROLE_TONE[role] || 'muted'}`), labelOverride || ROLE_LABELS[role] || role),
    span('lane-count', summary),
    list.length ? h('button', { class: 'lane-toggle', attrs: { type: 'button' },
      dataset: { action: 'lane-toggle', lane: laneKey } }, expanded ? '收起' : '展开') : null));
  if (!list.length) return lane;
  if (!expanded) return lane;
  for (const agent of list.filter((a) => str(a.status) !== 'done')) {
    const agentId = str(agent.id); const status = str(agent.status, 'idle'); const current = tasks.find((task) => str(task.agentId) === agentId && str(task.status) === 'running')
      || tasks.find((task) => str(task.agentId) === agentId && str(task.status) === 'queued');
    const card = div(`agent-card${isFlashing(`agent:${agentId}`) ? ' is-flash' : ''}`);
    card.append(
      div('agent-top', span('agent-name', str(agent.name, agentId || 'agent')),
        span(`status-inline tone-${toneOf(status)}`, dot(toneOf(status), status === 'working' ? 'pulse' : ''), labelOf(AGENT_STATUS, status, status))),
      div('agent-task', current ? str(current.title) : (str(agent.lastText) || '暂无进行中任务')),
      div('agent-meta', span('', `完成 ${fmtInt(agent.taskDone)}`), span('', `在办 ${fmtInt(agent.taskOpen)}`), agent.model ? span('', str(agent.model)) : null));
    card.append(agentUsage(agent));
    lane.append(card); }
  return lane; }
function agentUsage(agent) {
  const turns = numOrNull(agent.turns); const steps = numOrNull(agent.steps);
  const tokens = numOrNull(agent.tokens); const rate = numOrNull(agent.tokensPerSec);
  if (!turns && !steps && !tokens) return div('agent-usage dim', span('', '暂无调用统计'));
  return div('agent-usage',
    span('', `${fmtInt(turns)} 轮`), span('', `${fmtInt(steps)} 步`),
    span('', `${rate === null ? '—' : rate.toFixed(1)} tok/s`),
    span('', fmtTokens(tokens))); }
function taskNode(task) {
  const id = str(task.id); const status = str(task.status, 'queued'); const expanded = store.ui.expanded.has(`task:${id}`);
  const fresh = !(store.ui.taskSeen || (store.ui.taskSeen = new Set())).has(id);
  if (fresh) store.ui.taskSeen.add(id);
  const wrap = div(`task${fresh ? ' task-enter' : ''}${isFlashing(`task:${id}`) ? ' is-flash' : ''}`); const row = actionBtn('task-row', 'toggle-task', id,
    dot(toneOf(status), status === 'running' ? 'pulse' : ''),
    span('task-title', str(task.title, '（未命名任务）')), span('task-agent', str(task.agentName, '—')),
    span('task-kind', str(task.kind, 'task')), span('task-dur', fmtDuration(task.startedAt, task.endedAt)));
  row.setAttribute('aria-expanded', expanded ? 'true' : 'false');
  wrap.append(row);
  if (expanded) wrap.append(taskBody(task)); return wrap; }
function taskBody(task) {
  const body = div('task-body');
  if (task.brief) body.append(detailLine('简述', str(task.brief))); const result = task.result && typeof task.result === 'object' ? task.result : null;
  if (result) {
    if (result.summary) body.append(detailLine('结果', str(result.summary)));
    if (result.confidence) body.append(detailLine('置信度', labelOf(CONFIDENCE, result.confidence, str(result.confidence))));
    if (strList(result.chainIds).length) body.append(detailLine('链路', strList(result.chainIds).join(', '), true));
    if (strList(result.findingIds).length) body.append(detailLine('发现', strList(result.findingIds).join(', '), true)); }
  if (task.dedupKey) body.append(detailLine('去重键', str(task.dedupKey), true));
  body.append(detailLine('时间', `创建 ${fmtTime(task.createdAt)} · 开始 ${fmtTime(task.startedAt)} · 结束 ${fmtTime(task.endedAt)}`)); return body; }

/* ---------- 12. 链路台账 ---------- */
function statCard(label, value) { return div('stat', span('stat-v', str(value)), span('stat-k', label)); }
function chainVerdict(chain) {
  // 把链分成四类：有分 / 待定（证据不足）/ 已定罪 0 分 / 未评
  const score = chain.score || null;
  if (!score) return 'unscored';
  const total = numOrNull(score.total);
  if (total === null) return 'pending';
  const kind = str(score.verdictKind, '');
  if (kind === 'insufficient' || str(chain.status) === 'pending-info') return 'pending';
  if (total <= 0) return 'zero';
  return 'scored';
}
function renderLedger() {
  const allChains = arr(store.view.chains);
  const dupCount = allChains.filter((chain) => str(chain.status) === 'duplicate').length;
  // 重复链（引擎已合并的同汇点同入口）默认不展示，只报个数
  const chains = allChains.filter((chain) => str(chain.status) !== 'duplicate');
  const groups = { scored: [], pending: [], zero: [], unscored: [] };
  for (const chain of chains) groups[chainVerdict(chain)].push(chain);
  const totals = chains.map((chain) => (chain.score ? numOrNull(chain.score.total) : null)).filter((v) => v !== null);
  const avg = totals.length ? totals.reduce((a, b) => a + b, 0) / totals.length : null;
  const wrap = div('view', viewHead('链路台账',
    `${chains.length} 条数据流链路${dupCount ? `（已合并重复 ${fmtInt(dupCount)} 条）` : ''}`),
    div('stat-row',
      statCard('审核中', String(chains.filter((c) => chainReview(c).state === 'reviewing').length)),
      statCard('待审核', String(chains.filter((c) => chainReview(c).state === 'pending').length)),
      statCard('已定论', String(chains.filter((c) => chainReview(c).state === 'concluded').length)),
      statCard('已定罪 0 分', String(groups.zero.length)),
      statCard('平均分', fmtScore(avg)))); const filterSelect = h('select', { class: 'select', dataset: { change: 'ledger-filter' }, attrs: { 'aria-label': '按状态筛选链路' } },
    ...LEDGER_FILTERS.map((item) => h('option', { value: item.id, text: item.label, selected: store.ui.ledgerFilter === item.id })));
  const sortSelect = h('select', { class: 'select', dataset: { change: 'ledger-sort' }, attrs: { 'aria-label': '链路排序方式' } },
    h('option', { value: 'score', text: '按分数排序', selected: store.ui.ledgerSort === 'score' }),
    h('option', { value: 'recent', text: '按更新时间', selected: store.ui.ledgerSort === 'recent' }));
  wrap.append(div('toolbar', filterSelect, sortSelect, span('toolbar-spacer'), actionBtn('btn small ghost', 'ledger-reset', null, '重置筛选')));
  const verdictFilters = ['scored', 'pending', 'zero', 'unscored'];
  const reviewFilters = { reviewing: 'reviewing', pendingReview: 'pending', concluded: 'concluded' };
  // 入口标签分三种：库函数（.so）、ELF 可执行、内部；筛选时归为一类
  const authFilters = { authPre: '认证前', authPost: '认证后',
    authLocal: '库函数入口|ELF 入口|内部入口|本地入口',
    authUnknown: '鉴权未知' };
  let filtered = chains.filter((chain) => {
    const f = store.ui.ledgerFilter;
    if (f === 'all') return true;
    if (reviewFilters[f]) return chainReview(chain).state === reviewFilters[f];
    if (authFilters[f]) {
      const state = str(chain.authState, '鉴权未知');
      const allowed = authFilters[f].split('|');
      return allowed.includes(state);
    }
    if (f === 'outOfScope') return str(chain.status) === 'out-of-scope' || str(chain.scope) === 'out';
    if (verdictFilters.includes(f)) return chainVerdict(chain) === f;
    return str(chain.status) === f;
  });
  // 默认不展示"已定罪 0 分"：它们数量最多、信息量为零，用筛选器或统计卡片看总数即可。
  if (store.ui.ledgerFilter === 'all') {
    filtered = filtered.filter((chain) => chainVerdict(chain) !== 'zero');
    // 范围外（.ko/文件系统工具/前端）默认也不展示，避免干扰判断
    filtered = filtered.filter((chain) => str(chain.status) !== 'out-of-scope'
      && str(chain.scope) !== 'out');
    // 默认先看"需要处理的"：审核中 + 待审核 排在前面
    filtered.sort((a, b) => {
      const rank = (c) => (chainReview(c).state === 'reviewing' ? 0 : chainReview(c).state === 'pending' ? 1 : 2);
      const diff = rank(a) - rank(b);
      if (diff) return diff;
      const av = a.score ? numOrNull(a.score.total) : null;
      const bv = b.score ? numOrNull(b.score.total) : null;
      return (bv === null ? -1 : bv) - (av === null ? -1 : av);
    });
  }
  filtered = filtered.slice().sort((a, b) => {
    if (store.ui.ledgerSort === 'recent') return (Date.parse(str(b.updatedAt)) || 0) - (Date.parse(str(a.updatedAt)) || 0); const av = a.score ? numOrNull(a.score.total) : null;
    const bv = b.score ? numOrNull(b.score.total) : null; return (bv === null ? -1 : bv) - (av === null ? -1 : av); });
  if (!chains.length) {
    wrap.append(emptyState({ iconName: 'layers', title: '还没有候选链路', text: '进入标记与分析阶段后，source → sink 的数据流链会出现在这里。' })); } else if (!filtered.length) {
    wrap.append(emptyState({ iconName: 'layers', title: '该筛选下没有链路', text: '换个状态看看。', actions: [actionBtn('btn small', 'ledger-reset', null, '查看全部')] })); } else {
    const list = div('chain-list');
    // 排序：认证前 → 认证后 → 其它；同级按分数。
    const authRank = (chain) => {
      const state = str(chain.authState);
      return state === '认证前' ? 0 : state === '认证后' ? 1 : 2;
    };
    filtered = filtered.slice().sort((a, b) => {
      const diff = authRank(a) - authRank(b);
      if (diff) return diff;
      const av = a.score ? numOrNull(a.score.total) : null;
      const bv = b.score ? numOrNull(b.score.total) : null;
      return (bv === null ? -1 : bv) - (av === null ? -1 : av);
    });
    const primary = filtered.filter((chain) => authRank(chain) < 2);
    const rest = filtered.filter((chain) => authRank(chain) === 2);
    // 认证前/后：直接平铺（这两类最重要）
    const shown = Math.max(200, numOrNull(store.ui.ledgerShown) || 200);
    for (const chain of primary.slice(0, shown)) list.append(chainNode(chain));
    if (primary.length > shown) {
      list.append(actionBtn('btn small ghost chain-more', 'ledger-more', null,
        `还有 ${fmtInt(primary.length - shown)} 条，显示更多`));
    }
    // 其它：按入口类型折叠，默认不展开（省 DOM）。
    // 库函数 / ELF 函数只是代码单元，鉴权对它们"不适用"，单独归类给后续复用。
    const groups = [
      { id: 'net', label: '网络入口·鉴权未知',
        match: (chain) => str(chain.entryType) === '网络入口' && str(chain.authState) === '鉴权未知' },
      { id: 'lib', label: '库函数（已分析，供复用）',
        match: (chain) => str(chain.entryType) === '库函数' },
      { id: 'elf', label: 'ELF 函数（已分析，供复用）',
        match: (chain) => str(chain.entryType) === 'ELF函数' },
      { id: 'other', label: '其它（内部文件 / 未定位）',
        match: (chain) => !['网络入口', '库函数', 'ELF函数'].includes(str(chain.entryType)) },
    ];
    const expanded = store.ui.ledgerGroups || (store.ui.ledgerGroups = new Set());
    for (const group of groups) {
      const picked = rest.filter(group.match);
      if (!picked.length) continue;
      const open = expanded.has(group.id);
      list.append(actionBtn(`ledger-group${open ? ' open' : ''}`, 'ledger-group', group.id,
        span('ledger-group-caret', open ? '▾' : '▸'),
        span('ledger-group-label', `${group.label} · ${fmtInt(picked.length)}`),
        span('ledger-group-hint', open ? '收起' : '展开')));
      if (open) {
        for (const chain of picked.slice(0, 120)) list.append(chainNode(chain));
        if (picked.length > 120) {
          list.append(span('ledger-group-more', `还有 ${fmtInt(picked.length - 120)} 条未展开`));
        }
      }
    }
    wrap.append(list); }
  return wrap; }
function scoreBand(total) { return total === null ? 'none' : total < 40 ? 'r0' : total < 60 ? 'r1' : total < 80 ? 'r2' : 'r3'; }
function scoreRing(score) {
  const total = score ? numOrNull(score.total) : null; const pct = total === null ? 0 : Math.max(0, Math.min(100, total)); const radius = 22; const circumference = 2 * Math.PI * radius;
  const svg = document.createElementNS(SVG_NS, 'svg');
  for (const [key, value] of Object.entries({ viewBox: '0 0 52 52', width: '52', height: '52', 'aria-hidden': 'true' })) svg.setAttribute(key, value);
  for (const [cls, offset] of [['ring-bg', null], ['ring-fg', String(circumference * (1 - pct / 100))]]) {
    const circle = document.createElementNS(SVG_NS, 'circle');
    for (const [key, value] of Object.entries({
      cx: '26', cy: '26', r: String(radius), fill: 'none', 'stroke-width': '4', class: cls, 'stroke-dasharray': String(circumference),
    })) circle.setAttribute(key, value);
    if (offset !== null) circle.setAttribute('stroke-dashoffset', offset);
    svg.append(circle); }
  const ring = div(`ring band-${scoreBand(total)}`, svg, span('ring-label', total === null ? '—' : String(Math.round(total))));
  ring.title = total === null ? '未评分' : `总分 ${total}`; return ring; }
function chainReview(chain) {
  const review = chain.review || {};
  return { state: str(review.state, 'pending'), label: str(review.label, '待审核'),
    agent: str(review.agent, ''), task: str(review.task, ''), detail: str(review.detail, '') };
}
function reviewBadge(chain) {
  const rv = chainReview(chain);
  const tone = rv.state === 'reviewing' ? 'info' : rv.state === 'concluded' ? 'ok' : 'warn';
  const node = span(`review-badge tone-${tone}`, rv.label);
  const tip = [rv.agent ? `负责人：${rv.agent}` : '', rv.task, rv.detail].filter(Boolean).join(' · ');
  if (tip) node.title = tip;
  if (rv.agent) node.append(span('review-agent', rv.agent.slice(0, 14)));
  return node;
}
function vulnTag(chain) {
  // 几个字的漏洞类型标签：一眼知道这条链是什么洞
  const label = str(chain && chain.vulnType, '');
  if (!label) return null;
  const tone = label === '待定性' ? 'muted'
    : label === '命令执行' ? 'danger'
      : label === '内存破坏' || label === '格式化字符串' ? 'warn'
        : label === '认证绕过' ? 'info' : 'ok';
  return span(`vuln-tag tone-${tone}`, label);
}
function authTag(chain) {
  // 鉴权状态只回答"要不要登录"：认证前 / 认证后 / 鉴权未知。
  // 库函数本身没有入口概念，谈不上认证前后——这类链不显示鉴权标签（见 entryTypeTag）。
  const label = str(chain && chain.authState, '');
  if (!label) return null;
  if (!['认证前', '认证后', '鉴权未知'].includes(label)) return null;
  const tone = label === '认证前' ? 'danger' : label === '认证后' ? 'ok' : 'muted';
  const node = span(`auth-tag tone-${tone}`, label);
  const evidence = str(chain && chain.authEvidence, '');
  if (label === '认证前') node.title = evidence || '不用登录就能触达（认证前）';
  else if (label === '认证后') node.title = evidence || '需要登录/会话（认证后）';
  else node.title = evidence || '还没有鉴权结论：需要分析者补证据';
  return node;
}

function entryTypeTag(chain) {
  // 入口类型是另一个维度：网络入口 / 本地入口 / 库函数 / ELF函数 / 未定位。
  // 库函数与 ELF 函数只是代码单元，鉴权由调用者决定，标"不适用"而不是"认证前"。
  const type = str(chain && chain.entryType, '');
  if (!type) return null;
  const notEntry = type === '库函数' || type === 'ELF函数';
  const tone = type === '网络入口' ? 'info' : notEntry ? 'muted' : 'info';
  const node = span(`vuln-tag tone-${tone}`, notEntry ? `${type}·鉴权不适用` : type);
  node.title = notEntry
    ? '这是可被调用的代码单元，不是请求入口；鉴权取决于它的调用者'
    : '该链的请求入口类型';
  return node;
}
function qemuTag(chain) {
  // QEMU 复现状态：跑通 / 跑不通 / 环境没起来（不改分）
  const qemu = chain && chain.score && chain.score.qemu;
  if (!qemu || typeof qemu !== 'object') return null;
  const worked = qemu.worked;
  let node;
  if (worked === true) node = span('vuln-tag tone-ok', 'QEMU 已复现');
  else if (worked === false) node = span('vuln-tag tone-warn', 'QEMU 未复现');
  else node = span('vuln-tag tone-muted', '未经 QEMU 校验');
  node.title = str(qemu.note) || (worked ? 'QEMU 内实跑结果' : 'QEMU 环境未就绪，分数未调整');
  return node;
}
function scopeTag(chain) {
  // 范围外：.ko 内核模块、文件系统工具（fsck.ext2 等）——不是产品攻击面
  const status = str(chain && chain.status);
  if (status !== 'out-of-scope' && str(chain && chain.scope) !== 'out') return null;
  const node = span('vuln-tag tone-muted', '范围外');
  node.title = '.ko 内核模块 / 文件系统工具 / 分析草稿，不在产品攻击面内，不参与评分';
  return node;
}
function chainNode(chain) {
  const id = str(chain.id); const status = str(chain.status, 'candidate'); const expanded = store.ui.expanded.has(`chain:${id}`);
  const wrap = div(`chain${isFlashing(`chain:${id}`) ? ' is-flash' : ''}`); const head = actionBtn('chain-head', 'toggle-chain', id,
    div('chain-main', div('chain-title', vulnTag(chain), authTag(chain), entryTypeTag(chain), scopeTag(chain), qemuTag(chain), span('', str(chain.title, '未命名链路')), badge(labelOf(CHAIN_STATUS, status, status), toneOf(status)), reviewBadge(chain)),
      div('chain-route', span('mono', str(chain.entryPoint, '—')), span('arrow', icon('chevronRight', 12)), span('mono', str(chain.sink, '—')))),
    scoreRing(chain.score));
  head.setAttribute('aria-expanded', expanded ? 'true' : 'false');
  wrap.append(head);
  if (expanded) wrap.append(chainBody(chain)); return wrap; }
function chainBody(chain) {
  const box = div('chain-body');
  if (arr(chain.steps).length) box.append(sectionBlock('传播路径', timeline(arr(chain.steps))));
  if (arr(chain.evidence).length) box.append(sectionBlock('证据', evidenceList(arr(chain.evidence))));
  if (chain.score) box.append(sectionBlock('评分拆解', scoreBreakdown(chain.score)));
  if (arr(chain.audits).length) {
    box.append(sectionBlock('审计结论', div('', ...arr(chain.audits).map((audit) => div('audit-line',
      badge(labelOf(VERDICT, audit.verdict, str(audit.verdict) || '—'), toneOf(audit.verdict)),
      span('mono', str(audit.auditor, '—')), span('', str(audit.note))))))); }
  const cveOverlap = strList(chain.cveOverlap); const meta = [];
  if (cveOverlap.length) meta.push(`CVE 重叠：${cveOverlap.join(', ')}`);
  if (chain.bypassOf) meta.push(`绕过自：${str(chain.bypassOf)}`);
  if (chain.emulation && typeof chain.emulation === 'object') {
    const emu = chain.emulation;
    meta.push(`仿真：${emu.feasible ? '可行' : '不可行'}${emu.env ? ` · ${str(emu.env)}` : ''}${emu.notes ? ` · ${str(emu.notes)}` : ''}`); }
  meta.push(`创建者：${str(chain.createdBy, '—')} · 更新于 ${fmtTime(chain.updatedAt)}`);
  box.append(div('meta-lines', ...meta.map((line) => div('meta-line', line)))); return box; }
function timeline(steps) {
  const list = h('ol', { class: 'timeline' });
  steps.forEach((step, index) => {
    const kind = str(step.kind, 'propagate');
    list.append(h('li', { class: 'tl-step' }, span(`tl-dot k-${kind}`, String(step.seq == null ? index + 1 : step.seq)),
      div('tl-body',
        div('tl-head', span('mono tl-fn', `${str(step.fn, '?')}()`),
          step.file ? span('mono tl-loc', `${str(step.file)}${step.line ? `:${str(step.line)}` : ''}`) : null),
        step.transform ? div('tl-line', span('tl-k', '变换'), span('mono', str(step.transform))) : null,
        step.filter ? div('tl-line', span('tl-k', '过滤'), span('mono', filterLabel(step.filter))) : null,
        step.note ? div('tl-note', str(step.note)) : null))); }); return list; }
function filterLabel(value) {
  const text = str(value).trim();
  if (!text || /^(无证据|没有证据|无过滤|none|null|n\/a)$/i.test(text) || text === '无') return '不存在';
  if (/^(待定|未知|未确认|待确认)/.test(text)) return '未确认';
  if (/^未见/.test(text)) return '未发现';
  return text;
}
function evidenceList(items) {
  const box = div('evidence');
  for (const item of items) {
    box.append(div('evi', badge(str(item.kind, 'file'), 'info'), span('mono', str(item.ref, '—')),
      item.hash ? span('evi-hash', str(item.hash)) : null,
      item.quote ? h('code', { class: 'evi-quote', text: str(item.quote) }) : null)); }
  return box; }
function scoreBreakdown(score) {
  const box = div('score-box', div('score-head',
    div('score-total', span('score-num', fmtInt(score.total)), span('score-max', '/100')),
    score.grade ? span('grade', `${str(score.grade)} 级`) : null,
    span('card-sub', score.judge ? `评审：${str(score.judge)}` : '')), dimBars(score)); const caps = strList(score.caps);
  if (caps.length) box.append(div('caps', ...caps.map((cap) => span('cap', cap))));
  if (score.notes) box.append(h('p', { class: 'score-notes', text: str(score.notes) }));
  if (score.at) box.append(div('score-at', `评定于 ${fmtTime(score.at)}`)); return box; }
function dimBars(score) {
  const list = div('dim-list');
  for (const dim of SCORE_DIMS) {
    const value = numOrNull(score[dim.key]); const pct = value === null ? 0 : Math.max(0, Math.min(100, (value / dim.max) * 100));
    const tone = pct >= 60 ? 'ok' : pct >= 35 ? 'warn' : 'danger';
    list.append(div('dim-row', span('dim-label', dim.label),
      div('dim-track', h('div', { class: `dim-fill ${tone}`, style: { width: `${pct}%` } })),
      span('dim-val', value === null ? '—' : `${value}/${dim.max}`))); }
  return list; }

/* ---------- 13. 评分卡 ---------- */
function distributionOf(view) {
  const entries = Object.entries(view.scores.distribution || {}).map(([label, value]) => [label, numOrNull(value)]).filter(([, value]) => value !== null);
  if (entries.length) return entries.map(([label, value]) => ({ label, count: value })); return [[0, 19], [20, 39], [40, 59], [60, 79], [80, 100]].map(([min, max]) => ({
    label: `${min}-${max}`,
    count: arr(view.chains).filter((chain) => {
      const total = chain.score ? numOrNull(chain.score.total) : null; return total !== null && total >= min && total <= max;
    }).length, })); }
function miniDims(score) {
  const box = div('mini-dims');
  for (const dim of SCORE_DIMS) {
    const value = numOrNull(score[dim.key]); const pct = value === null ? 0 : Math.max(0, Math.min(100, (value / dim.max) * 100));
    box.append(h('span', { class: 'mini-dim', attrs: { title: `${dim.label} ${value === null ? '—' : value}/${dim.max}` } },
      h('i', { style: { height: `${Math.max(6, Math.round(pct))}%` } }))); }
  return box; }
function rulesDetails() {
  return h('details', { class: 'rules' },
    h('summary', {}, icon('alert', 14), span('', '评分规则与硬性上限')),
    div('rules-body',
      div('', h('h4', { text: '六维权重（合计 100）' }),
        h('ul', { class: 'rules-list' }, ...SCORE_DIMS.map((dim) => h('li', { text: `${dim.label}：${dim.max}` })))),
      div('', h('h4', { text: '硬性上限' }),
        h('ul', { class: 'rules-list' }, h('li', { text: '无代码证据：总分 ≤ 40' }),
          h('li', { text: '无仿真复现：总分 ≤ 70' }), h('li', { text: '仅 KEV 覆盖且无绕过：总分 ≤ 30' }))),
      div('', h('h4', { text: '等级' }), h('ul', { class: 'rules-list' },
        h('li', { text: 'A：≥ 80' }), h('li', { text: 'B：60 – 79' }), h('li', { text: 'C：40 – 59' }), h('li', { text: 'D：< 40' }))))); }
function scoreAxes(score) {
  if (!score) return span('muted', '-');
  const reach = score.reachable ? span('tag tone-ok', '可达') : span('tag tone-danger', '不可达');
  const impact = (score.impact && numOrNull(score.impact.score)) || 0;
  const verify = (score.verification && numOrNull(score.verification.score)) || 0;
  const stage = str(score.verification && score.verification.stage, 'none');
  return div('score-axes', reach, span('axis', '危害 ' + impact + '/50'),
    span('axis', '验证 ' + verify + '/50 · ' + stage));
}
function renderScorecard() {
  const view = store.view; const scored = arr(view.chains).filter((chain) => chain.score && numOrNull(chain.score.total) !== null); const distribution = distributionOf(view);
  const maxCount = Math.max(1, ...distribution.map((item) => item.count)); const histogram = div('histogram');
  for (const item of distribution) {
    histogram.append(div('hist-col', span('hist-val', String(item.count)),
      div('hist-bar-wrap', h('div', { class: 'hist-bar', style: { height: `${Math.max(3, Math.round((item.count / maxCount) * 100))}%` } })),
      span('hist-label', item.label))); }
  const wrap = div('view', viewHead('评分卡', `${scored.length} 条链路已评分`),
    div('score-summary',
      div('summary-stat', span('summary-num', fmtScore(view.scores.average)), span('summary-k', '全部链路均分')),
      div('summary-stat', span('summary-num', fmtScore(view.scores.verifiedAverage)), span('summary-k', '已验证链路均分')),
      histogram));
  if (!scored.length) {
    wrap.append(emptyState({
      iconName: 'chart', title: '还没有评分',
      text: '评审阶段会从可达性、可控性、绕过性、可利用性、还原度、新颖度六个维度给链路打分。', })); } else {
    const sorted = scored.slice().sort((a, b) => numOrNull(b.score.total) - numOrNull(a.score.total));
    wrap.append(dataTable(['链路', '状态', '六维评分', '总分', '等级', '评审'], sorted.map((chain) => [
      [str(chain.title, '未命名链路'), 'cell-title'],
      badge(labelOf(CHAIN_STATUS, chain.status, str(chain.status)), toneOf(chain.status)),
      scoreAxes(chain.score),
      [fmtInt(chain.score.total), 'num-cell'],
      chain.score.grade ? span('grade', `${str(chain.score.grade)} 级`) : span('muted', '—'),
      [str(chain.score.judge, '—'), 'mono'],]))); }
  wrap.append(rulesDetails()); return wrap; }

/* ---------- 14. 审计 ---------- */
function renderOversightView() {
  const reports = arr(store.view && store.view.oversight);
  const wrap = div('view', viewHead('监督', `${reports.length} 份独立报告 · 只向 commander 汇报`));
  if (!reports.length) {
    wrap.append(emptyState({ iconName: 'alert', title: '还没有监督报告',
      text: '监督 agent 会在每个阶段检查怠工、单点堆积与零 token 模板，并通过独立渠道汇报。' }));
    return wrap; }
  for (const report of reports.slice().reverse()) {
    const counts = report.counts || {};
    const card = div('panel-card oversight-card',
      div('card-head', span('card-title', fmtTime(report.at)),
        span('card-sub', `agent ${fmtInt(counts.agents)} · running ${fmtInt(counts.running)} · queued ${fmtInt(counts.queued)}`)),
      div('oversight-summary', str(report.summary, '')));
    const findings = arr(report.findings);
    if (findings.length) {
      for (const item of findings) card.append(div(`oversight-finding tone-${str(item.severity) === 'high' ? 'danger' : 'warn'}`,
        span('oversight-title', str(item.title)), span('oversight-detail', str(item.detail))));
    } else card.append(div('oversight-ok', '本轮未发现怠工'));
    wrap.append(card); }
  return wrap; }
function renderAuditView() {
  const audits = arr(store.view.audits); const wrap = div('view', viewHead('审计', `${audits.length} 份审计结论`));
  if (!audits.length) {
    wrap.append(emptyState({ iconName: 'shieldcheck', title: '还没有审计记录', text: '审计在评审阶段自动触发：侦察抽样核对、标记覆盖检查、分析结论复核。' })); return wrap; }
  for (const [scope, title] of [['recon', '侦察审计'], ['marker', '标记审计'], ['analysis', '分析审计']]) {
    const list = audits.filter((audit) => str(audit.scope) === scope);
    if (list.length) wrap.append(sectionBlock(`${title} · ${list.length}`, div('audit-grid', ...list.map(auditCard)))); }
  const rest = audits.filter((audit) => !['recon', 'marker', 'analysis'].includes(str(audit.scope)));
  if (rest.length) wrap.append(sectionBlock('其他审计', div('audit-grid', ...rest.map(auditCard)))); return wrap; }
function auditCard(audit) {
  const card = div(`audit-card${isFlashing(`audit:${str(audit.id)}`) ? ' is-flash' : ''}`);
  card.append(div('audit-head', div('audit-subject mono', str(audit.subject, '—')),
    div('audit-right', badge(labelOf(VERDICT, audit.verdict, str(audit.verdict) || '—'), toneOf(audit.verdict)),
      audit.score != null ? span('audit-score', `${fmtInt(audit.score)} 分`) : null)));
  card.append(div('audit-meta', span('', `审计员 ${str(audit.auditor, '—')}`), span('', fmtTime(audit.createdAt))));
  if (audit.rubric && typeof audit.rubric === 'object') {
    const rubric = div('rubric');
    for (const [key, value] of Object.entries(audit.rubric)) {
      if (numOrNull(value) === null) continue;
      rubric.append(h('span', { class: 'rubric-item' }, span('', RUBRIC_LABELS[key] || key), h('b', { text: String(value) }))); }
    if (rubric.children.length) card.append(rubric); }
  const samples = arr(audit.samples);
  if (samples.length) {
    card.append(dataTable(['样本', '期望', '实际', '命中'], samples.map((sample) => [
      [str(sample.ref, '—'), 'mono'], str(sample.expected, '—'), str(sample.observed, '—'),
      badge(sample.match === true ? '命中' : sample.match === false ? '未命中' : '未判定',
        sample.match === true ? 'ok' : sample.match === false ? 'warn' : 'muted'),
    ]), 'data-table sample-table')); }
  if (audit.notes) card.append(h('p', { class: 'audit-notes', text: str(audit.notes) })); return card; }

/* ---------- 15. 报告 ---------- */
function reportBody(data) {
  const markdown = str(data.markdown); const doc = div('report-doc md');
  if (markdown) {
    if (window.MD && typeof window.MD.render === 'function') doc.innerHTML = window.MD.render(markdown); // MD.render 先转义全部文本再套格式
    else doc.innerHTML = `<pre class="md-fallback">${escapeHtml(markdown)}</pre>`; // 兜底路径同样先转义
  } else {
    doc.append(h('p', { class: 'empty-text', text: '报告正文为空，可下载 .md / .html 查看。' })); }
  const tocItems = window.MD && typeof window.MD.toc === 'function' ? window.MD.toc(markdown) : []; const toc = div('report-toc', div('toc-title', '目录'));
  if (tocItems.length) {
    const list = h('ul', { class: 'toc-list' });
    for (const item of tocItems) {
      const link = h('button', { class: 'toc-link', attrs: { type: 'button' }, text: item.text });
      link.title = item.text;
      link.addEventListener('click', () => {
        const heading = doc.querySelector(`#${item.id}`);
        if (!heading) return;
        heading.scrollIntoView({ behavior: REDUCED_MOTION ? 'auto' : 'smooth', block: 'start' });
        heading.classList.add('is-flash');
        setTimeout(() => heading.classList.remove('is-flash'), 900); });
      list.append(h('li', {}, link)); }
    toc.append(list); } else toc.append(div('toc-empty', markdown ? '报告没有二级标题' : '—')); return div('report-body', toc, doc); }
function renderReportView() {
  const view = store.view; const report = view.report || {}; const wrap = div('view', viewHead('报告', report.available ? '报告已生成，可下载或复制摘要' : '尚未生成报告'));
  if (!report.available) {
    wrap.append(div('report-empty', div('empty-icon', icon('doc', 22)),
      h('p', { text: '任务进入审计 / 成文阶段后可以生成报告。报告会汇总侦察结论、候选链路、六维评分与审计意见。' }),
      actionBtn('btn primary', 'report-build', null, icon('refresh', 14), span('', isBusy('report.build') ? '生成中…' : '生成报告')))); return wrap; }
  const base = `/api/engagements/${encodeURIComponent(view.engagement.id)}/report`; const copyBtn = actionBtn('btn small', 'copy-summary', null, icon('copy', 14), span('', '复制摘要'));
  copyBtn.disabled = !(store.report.status === 'ready' && store.report.data);
  wrap.append(div('report-toolbar',
    div('report-meta', badge('已生成', 'ok'),
      report.generatedAt ? span('', `生成于 ${fmtTime(report.generatedAt)}`) : null,
      report.path ? span('report-path mono', str(report.path)) : null),
    div('toolbar-actions',
      h('a', { class: 'btn small', href: `${base}.md`, attrs: { download: 'report.md' } }, icon('download', 14), span('', '下载 .md')),
      h('a', { class: 'btn small', href: `${base}.html`, attrs: { download: 'report.html' } }, icon('download', 14), span('', '下载 .html')),
      copyBtn)));
  if (store.report.status === 'error') {
    wrap.append(div('report-error', span('', `报告载入失败：${str(store.report.error, '未知错误')}`), actionBtn('btn small', 'report-retry', null, '重试'))); } else if (store.report.status === 'ready' && store.report.data) {
    wrap.append(reportBody(store.report.data)); } else {
    wrap.append(div('loading-row', icon('refresh', 14, 'spin'), span('', '正在载入报告…'))); }
  return wrap; }
function ensureReport() {
  const view = store.view;
  if (!view || store.ui.tab !== 'report' || !view.report || !view.report.available) return; const key = viewKey();
  if (!key || store.report.key === key || store.report.pendingKey === key) return;
  loadReport(key); }
async function loadReport(key) {
  const id = store.engagementId;
  if (!id) return;
  store.report = { status: 'loading', key, pendingKey: key, data: null, error: null };
  render();
  try {
    const data = await api(`/api/engagements/${encodeURIComponent(id)}/report`, { timeout: 30000 });
    if (viewKey() !== key) return;
    store.report = { status: 'ready', key, pendingKey: key, data: data || {}, error: null }; } catch (error) {
    if (viewKey() !== key) return;
    store.report = { status: 'error', key, pendingKey: key, data: null, error: error.message }; }
  render(); }
function resetReportCache() { store.report = { status: 'idle', key: null, pendingKey: null, data: null, error: null }; }
function reloadReport() { resetReportCache(); ensureReport(); render(); }
async function copySummary() {
  const markdown = str((store.report.data || {}).markdown); const plain = window.MD && typeof window.MD.plain === 'function' ? window.MD.plain(markdown) : markdown;
  const summary = plain.slice(0, 600) || '（报告为空）';
  try {
    await navigator.clipboard.writeText(summary);
    showToast('摘要已复制到剪贴板', 'ok'); } catch {
    const area = h('textarea', { class: 'sr-only' });
    area.value = summary;
    document.body.append(area);
    area.select();
    try { document.execCommand('copy'); showToast('摘要已复制', 'ok'); } catch { showToast('复制失败，请手动选择报告文本', 'err'); }
    area.remove(); } }

/* ---------- 16. 弹窗基础设施 ---------- */
let modalState = null;
function mountModal({ title, subtitle = '', body, footer = [], previous = null, narrow = false }) {
  closeModal(); const prev = previous || document.activeElement; const dialog = div(`modal${narrow ? ' narrow' : ''}`,
    div('modal-head', div('', h('h2', { class: 'modal-title', id: 'modal-title', text: title }),
      subtitle ? h('p', { class: 'modal-sub', text: subtitle }) : null),
    h('button', { class: 'icon-btn', dataset: { action: 'close-modal' }, attrs: { type: 'button', 'aria-label': '关闭对话框' } }, icon('close', 16))),
    div('modal-body', body), footer.length ? div('modal-foot', ...footer) : null);
  dialog.setAttribute('role', 'dialog');
  dialog.setAttribute('aria-modal', 'true');
  dialog.setAttribute('aria-labelledby', 'modal-title'); const backdrop = div('modal-backdrop');
  backdrop.addEventListener('click', () => closeModal());
  if (!dom.modal) return;
  dom.modal.replaceChildren(backdrop, dialog);
  dom.modal.hidden = false;
  document.body.classList.add('modal-open'); const onKey = (event) => {
    if (event.key === 'Escape') { event.preventDefault(); event.stopPropagation(); closeModal(); }
    else if (event.key === 'Tab') trapFocus(event, dialog); };
  document.addEventListener('keydown', onKey, true);
  modalState = { previous: prev, onKey }; const first = dialog.querySelector('[data-autofocus]') || dialog.querySelector('input, textarea, button');
  if (first) first.focus({ preventScroll: true }); }
function closeModal() {
  if (!modalState) return; const { previous, onKey } = modalState;
  modalState = null;
  document.removeEventListener('keydown', onKey, true);
  if (dom.modal) { dom.modal.hidden = true; dom.modal.replaceChildren(); }
  document.body.classList.remove('modal-open');
  if (previous && typeof previous.focus === 'function' && (!document.contains || document.contains(previous))) {
    previous.focus({ preventScroll: true }); } }
function trapFocus(event, root) {
  const nodes = Array.from(root.querySelectorAll('button, [href], input, select, textarea, [tabindex]:not([tabindex="-1"])'))
    .filter((node) => !node.disabled && node.offsetParent !== null);
  if (!nodes.length) return; const first = nodes[0]; const last = nodes[nodes.length - 1]; const active = document.activeElement;
  if (event.shiftKey && (active === first || !root.contains(active))) { event.preventDefault(); last.focus(); }
  else if (!event.shiftKey && active === last) { event.preventDefault(); first.focus(); } }

/* ---------- 17. 设置弹窗 ---------- */
const DEFAULT_RUNTIMES = [
  { kind: 'openai', label: 'OpenAI 兼容接口', ready: false },
  { kind: 'dsh', label: 'DeepSeek Harness headless', ready: false },];
function formSection(title, ...content) { return div('form-section', span('form-section-title', title), ...content); }
function field(labelText, control, hint) {
  const id = control.id || `fld-${nextUid()}`;
  control.id = id; return div('field', h('label', { class: 'field-label', attrs: { for: id }, text: labelText }), control, hint ? span('field-hint', hint) : null); }
function textInput(name, value, placeholder = '') {
  return h('input', { class: 'input', type: 'text', name, value: str(value), attrs: { placeholder: str(placeholder), autocomplete: 'off' } }); }
function secretInput(name, masked, placeholder) {
  return h('input', { class: 'input', type: 'password', name, value: '', attrs: { placeholder, autocomplete: 'new-password' } }); }
function numberInput(name, value, opts = {}) {
  const attrs = { autocomplete: 'off' };
  for (const key of ['min', 'max', 'step']) if (opts[key] !== undefined) attrs[key] = String(opts[key]);
  return h('input', { class: 'input', type: 'number', name, value: value == null ? '' : String(value), attrs }); }
function textareaInput(name, value, placeholder = '') {
  const area = h('textarea', { class: 'input', name, attrs: { placeholder: str(placeholder), rows: '2' } });
  area.value = str(value); return area; }
function formErrorNode() { return h('p', { class: 'form-error', hidden: true }); }
function radioCards(name, items, selected) {
  const wrap = div('radio-cards');
  for (const item of items) {
    const value = str(item.value != null ? item.value : item.kind); const id = `radio-${nextUid()}`;
    const note = str(item.note != null ? item.note : item.ready === true ? '就绪' : item.ready === false ? '未就绪' : '');
    wrap.append(h('label', { class: 'radio-card', attrs: { for: id } },
      h('input', { type: 'radio', name, id, value, checked: value === str(selected) }),
      div('radio-text', span('radio-title', str(item.label, value)), note ? span(`radio-note${item.ready === true ? ' ready' : ''}`, note) : null))); }
  return wrap; }
function wireForm(form, label, busyText, onSubmit) {
  form.addEventListener('submit', async (event) => {
    event.preventDefault(); const errorEl = form.querySelector('.form-error');
    if (errorEl) errorEl.hidden = true; const submitBtn = dom.modal ? dom.modal.querySelector('button[type="submit"]') : null;
    if (submitBtn) { submitBtn.disabled = true; submitBtn.textContent = busyText; }
    const restore = () => { if (submitBtn) { submitBtn.disabled = false; submitBtn.textContent = label; } };
    try {
      await onSubmit(new FormData(form), errorEl); } catch (error) {
      if (errorEl) { errorEl.textContent = error.message; errorEl.hidden = false; } else showError(error.message);
      restore(); } }); }
async function openSettings(trigger) {
  const previous = trigger || document.activeElement;
  if (!store.settings) {
    try { store.settings = await api('/api/settings'); } catch (error) { showError(error.message); return; } }
  let idaStatus = null;
  try { idaStatus = await api('/api/ida/status'); } catch { /* 状态不可用不阻塞设置 */ }
  try { store.models = await api('/api/models'); } catch { store.models = null; }
  mountModal({
    title: '设置', subtitle: '运行时、执行路径与限流；密钥留空表示保持原值。',
    body: buildSettingsForm(store.settings || {}, idaStatus),
    footer: [actionBtn('btn ghost', 'close-modal', null, '取消'),
      h('button', { class: 'btn primary', attrs: { type: 'submit', form: 'settings-form' } }, '保存设置')],
    previous, }); }
function modelOptionsFor(provider, selected) {
  const catalog = store.models; const models = arr(catalog && catalog.models).filter((item) => !provider || item.provider === provider);
  return models.map((item) => h('option', { value: str(item.id), text: `${str(item.id)}${item.maxTokens ? ` · ${Math.round(item.maxTokens / 1024)}k` : ''}${item.ready ? '' : '（缺少密钥）'}`, selected: str(item.id) === str(selected) })); }
function modelPickerSection() {
  const catalog = store.models; const models = arr(catalog && catalog.models);
  if (!catalog || !models.length) {
    return formSection('模型（从 DSH 导入）',
      div('settings-hint', '未读取到 DSH 模型目录；请确认 DSH_HOME/profile 或使用下方高级运行时配置。')); }
  const selected = catalog.selected || {}; const providers = arr(catalog.providers).filter((item) => models.some((model) => model.provider === item.id));
  const providerSelect = h('select', { class: 'select', id: 'model-provider', dataset: { change: 'model-provider' } },
    ...providers.map((item) => h('option', {
      value: str(item.id), text: `${str(item.label, item.id)}${item.ready ? '' : '（缺少密钥）'}`,
      selected: str(item.id) === str(selected.provider) })));
  const modelSelect = h('select', { class: 'select', id: 'model-model' },
    ...modelOptionsFor(selected.provider, selected.model));
  providerSelect.value = str(selected.provider);
  modelSelect.value = str(selected.model);
  const current = models.find((item) => item.provider === selected.provider && item.id === selected.model);
  return formSection('模型（从 DSH 导入）',
    div('settings-hint', `来源：${str(catalog.source, 'DSH')} · profile ${str(catalog.profile, 'web')}；选择后立即生效，密钥从 DSH 凭据读取，不回显。`),
    div('form-grid grid-2',
      field('Provider', providerSelect),
      field('模型', modelSelect)),
    div('settings-actions', actionBtn('btn small primary', 'apply-model', null, '应用模型'),
      span('settings-hint', current
        ? `当前：${str(current.providerLabel, current.provider)} / ${str(current.id)}${current.ready ? '' : ' · 缺少密钥'}`
        : '当前模型不在目录中') ),
    h('div', { class: 'settings-hint', id: 'model-status-line',
      text: current ? `已选 ${str(current.provider)} / ${str(current.id)}` : '' })); }
function syncModelOptions(provider) {
  const select = document.getElementById('model-model');
  if (!select) return;
  const options = modelOptionsFor(provider, '');
  select.replaceChildren(...options); }
async function applyModelSelection() {
  const provider = document.getElementById('model-provider');
  const model = document.getElementById('model-model');
  if (!provider || !model) return;
  try {
    const result = await api('/api/models/select', { method: 'POST',
      body: { provider: str(provider.value), model: str(model.value) } });
    if (store.settings) store.settings.runtime = Object.assign({}, store.settings.runtime, result.runtime || {});
    const runtime = result.runtime || {};
    for (const [name, value] of [['runtime.baseUrl', runtime.baseUrl], ['runtime.model', runtime.model]]) {
      const input = document.querySelector(`[name="${name}"]`);
      if (input) input.value = str(value);
    }
    const line = document.getElementById('model-status-line');
    if (line) line.textContent = `已切换：${str(provider.value)} / ${str(model.value)}`;
    showToast(`模型已切换：${str(provider.value)} / ${str(model.value)}`, 'ok');
  } catch (error) { showToast(str(error && error.message, '切换失败'), 'err'); } }
function buildSettingsForm(settings, idaStatus) {
  const runtime = settings.runtime || {}; const dsh = settings.dsh || {}; const fofa = settings.fofa || {}; const ida = settings.ida || {}; const paths = settings.paths || {}; const limits = settings.limits || {}; const recon = settings.recon || {};
  const idaText = idaStatus
    ? `${idaStatus.ready ? '就绪' : '未就绪'} · ${str(idaStatus.message, '')}`
    : '状态未读取';
  const runtimes = (Array.isArray(settings.runtimes) ? settings.runtimes : []).filter((item) => item && typeof item === 'object');
  const runtimeOptions = runtimes.length ? runtimes : DEFAULT_RUNTIMES;
  const form = h('form', { class: 'settings-form', attrs: { id: 'settings-form' } });
  form.append(
    modelPickerSection(),
    formSection('侦察范围（默认只挖 0day）',
      div('settings-hint', '默认不跑 N-day CVE、不跑 FOFA。只有你明确要求并给出版本/测绘信息时才开启。'),
      div('form-grid grid-2',
        field('N-day CVE 侦察', radioCards('recon.cveEnabled', [
          { value: 'false', label: '关闭', note: '默认：不解析 CVE/KEV，不做 N-day 复述' },
          { value: 'true', label: '开启', note: '只查目标受影响/KEV，用于补丁绕过' },
        ], String(recon.cveEnabled === true))),
        field('FOFA 暴露面', radioCards('recon.fofaEnabled', [
          { value: 'false', label: '关闭', note: '默认：不做指纹/资产测绘' },
          { value: 'true', label: '开启', note: '只做一次简短指纹核验' },
        ], String(recon.fofaEnabled === true)))),
      field('二进制扫描范围（G1，只扫厂商自研 / HTTP 面）', radioCards('recon.scanScope', [
        { value: 'http', label: '默认：HTTP 面（httpd + CGI）', note: '让模型筛出 web 服务器与 CGI 处理器/程序；lighttpd、php 这类开源入口也扫' },
        { value: 'enhanced', label: '加强：再纳入全部厂商自研 ELF', note: 'HTTP 面 + 厂商自写 daemon / translator / 工具；非 HTTP 面的开源组件仍不扫' },
      ], str(recon.scanScope, 'http')))),
    formSection('运行时',
      radioCards('runtime.kind', runtimeOptions.map((item) => ({ value: str(item.kind), label: str(item.label, str(item.kind)), ready: item.ready === true })), str(runtime.kind, 'mock')),
      div('form-grid grid-2',
        field('Base URL', textInput('runtime.baseUrl', runtime.baseUrl, 'https://api.example/v1')),
        field('模型', textInput('runtime.model', runtime.model, 'MiniMax-M4')),
        field('API Key', secretInput('runtime.apiKey', runtime.apiKeyMasked, runtime.apiKeyMasked ? `已设置 ${str(runtime.apiKeyMasked)}，留空不变` : '未设置，留空不变')),
        field('温度', numberInput('runtime.temperature', runtime.temperature, { min: 0, max: 2, step: 0.1 })),
        field('超时（秒）', numberInput('runtime.timeoutSec', runtime.timeoutSec, { min: 10, max: 3600, step: 1 })))),
    formSection('DSH 路径',
      div('form-grid grid-2',
        field('Node 路径', textInput('dsh.nodePath', dsh.nodePath, 'C:\\...\\node.exe')),
        field('dsh 可执行文件', textInput('dsh.dshBin', dsh.dshBin, 'D:\\dsh\\app\\node_modules\\.bin\\dsh.cmd')),
        field('Profile', textInput('dsh.profile', dsh.profile, 'headless')),
        field('权限模式', textInput('dsh.permissionMode', dsh.permissionMode, 'danger-full-access')),
        field('超时（秒）', numberInput('dsh.timeoutSec', dsh.timeoutSec, { min: 30, max: 7200, step: 1 })))),
    formSection('FOFA',
      div('form-grid grid-2',
        field('密钥', secretInput('fofa.key', fofa.keyMasked, fofa.keyMasked ? `已设置 ${str(fofa.keyMasked)}，留空不变` : '未设置，留空不变')),
        field('接口地址', h('input', {
          class: 'input', type: 'text', value: str(fofa.baseUrl, 'https://fofa.info'),
          attrs: { readonly: 'readonly', 'aria-readonly': 'true' },
        }), '只读；由服务端配置'),
        field('在线查询', radioCards('fofa.liveEnabled', [
          { value: 'false', label: '关闭', note: '只解析本地导出，不消耗配额' },
          { value: 'true', label: '开启', note: '调用 FOFA API，消耗配额' },
        ], String(fofa.liveEnabled === true)), '默认关闭：本工具不主动探测第三方资产'),
        field('页面抽检', radioCards('fofa.pageProbe', [
          { value: 'false', label: '关闭', note: '只核验 FOFA 返回记录' },
          { value: 'true', label: '开启', note: '对 3–5 条结果做一次 HTTP GET（主动连接）' },
        ], String(fofa.pageProbe === true)), '需授权：开启后才会主动访问 FOFA 命中的资产'))),
    formSection('IDA 集成',
      div('settings-hint', span('', '内置 IDA idalib：无头导出函数/导入/xref/反编译，不需要 MCP 服务器。')),
      div('form-grid grid-2',
        field('启用', radioCards('ida.enabled', [
          { value: 'false', label: '关闭' },
          { value: 'true', label: '启用 IDA' },
        ], String(ida.enabled === true))),
        field('安装目录', textInput('ida.installDir', ida.installDir, 'D:\\IDA9')),
        field('idalib Python', textInput('ida.pythonPath', ida.pythonPath, '.venv-ida\\Scripts\\python.exe')),
        field('超时（秒）', numberInput('ida.timeoutSec', ida.timeoutSec, { min: 60, max: 7200, step: 1 }))),
      div('settings-actions', actionBtn('btn small ghost', 'ida-check', null, '检测 IDA'),
        span('settings-hint', '需要先运行 tools/setup_ida.py，并在 GUI 里接受一次许可证。')),
      h('div', { class: 'settings-hint', id: 'ida-status-line', text: idaText })),
    formSection('默认路径',
      div('form-grid grid-2',
        field('研究根目录', textInput('paths.defaultRoot', paths.defaultRoot, 'D:\\VulnResearch'),
          '目标没写路径时使用；优先找 <root>\\<品牌>\\<型号>，再退回根目录'))),
    formSection('限流',
      div('form-grid grid-3',
        field('分析 agent 上限', numberInput('limits.maxAnalysisAgents', limits.maxAnalysisAgents, { min: 1, max: 60, step: 1 })),
        field('最大并发', numberInput('limits.maxConcurrent', limits.maxConcurrent, { min: 1, max: 30, step: 1 })),
        field('最少抽样', numberInput('limits.sampleMin', limits.sampleMin, { min: 1, max: 20, step: 1 })),
        field('最多抽样', numberInput('limits.sampleMax', limits.sampleMax, { min: 1, max: 50, step: 1 })),
        field('最大轮次', numberInput('limits.maxRounds', limits.maxRounds, { min: 1, max: 20, step: 1 })))),
    formErrorNode());
  wireForm(form, '保存设置', '保存中…', async (data, errorEl) => {
    const val = (key) => str(data.get(key)).trim(); const num = (key) => { const n = numOrNull(data.get(key)); return n === null ? undefined : n; }; const patch = {
      runtime: {
        kind: val('runtime.kind') || 'mock', baseUrl: val('runtime.baseUrl'), model: val('runtime.model'),
        temperature: num('runtime.temperature'), timeoutSec: num('runtime.timeoutSec'), },
      dsh: {
        nodePath: val('dsh.nodePath'), dshBin: val('dsh.dshBin'), profile: val('dsh.profile'),
        permissionMode: val('dsh.permissionMode'), timeoutSec: num('dsh.timeoutSec'), },
      ida: {
        enabled: val('ida.enabled') === 'true', installDir: val('ida.installDir'),
        pythonPath: val('ida.pythonPath'), timeoutSec: num('ida.timeoutSec'), },
      paths: { defaultRoot: val('paths.defaultRoot') },
      fofa: { liveEnabled: val('fofa.liveEnabled') === 'true' },
      recon: {
        cveEnabled: val('recon.cveEnabled') === 'true',
        fofaEnabled: val('recon.fofaEnabled') === 'true',
        scanScope: val('recon.scanScope') || 'http', },
      limits: {
        maxAnalysisAgents: num('limits.maxAnalysisAgents'), maxConcurrent: num('limits.maxConcurrent'),
        sampleMin: num('limits.sampleMin'), sampleMax: num('limits.sampleMax'), maxRounds: num('limits.maxRounds'), }, };
    if (val('runtime.apiKey')) patch.runtime.apiKey = val('runtime.apiKey');
    if (val('fofa.key')) patch.fofa.key = val('fofa.key');
    try {
      const updated = await api('/api/settings', { method: 'POST', body: patch });
      if (updated && typeof updated === 'object') store.settings = updated;
      closeModal();
      showToast('设置已保存', 'ok');
      render(); } catch (error) {
      errorEl.textContent = error.message;
      errorEl.hidden = false;
      throw error; } }); return form; }

/* ---------- 18. 新建目标 / 任务 / 人工放行 ---------- */
function openNewTarget(trigger) {
  const previous = trigger || document.activeElement;
  const form = h('form', { class: 'settings-form', attrs: { id: 'target-intake-form' } });
  form.append(
    div('intake-hint',
      h('p', { text: '用一句话说明目标：品牌/型号/版本、制品或固件路径。系统会自动补全，确认前还能改。' }),
      h('p', { class: 'dim', text: '例：分析 ASUSTOR AS6704T，ADM 4.2.5，固件在 D:\\fw\\as6704t.bin；没写路径时默认用 D:\\VulnResearch（可在设置里改）' })),
    field('目标描述', textareaInput('intakeText', '',
      '分析 QNAP TS-453D，QTS 5.1.0，制品目录 D:\\samples\\qnap，源码在 D:\\src\\qts')),
    formErrorNode());
  wireForm(form, '解析并补全', '解析中…', async (data) => {
    const text = str(data.get('intakeText')).trim();
    if (!text) throw new Error('请先描述目标');
    const result = await api('/api/targets/intake', { method: 'POST', body: { text } });
    closeModal();
    openTargetConfirm(result, previous);
  });
  mountModal({
    title: '新建分析目标',
    subtitle: '自然语言描述 → 自动补全 → 确认建档。',
    body: form,
    footer: [actionBtn('btn ghost', 'close-modal', null, '取消'),
      h('button', { class: 'btn primary', attrs: { type: 'submit', form: 'target-intake-form' } }, '解析并补全')],
    previous, });
  const input = form.querySelector('textarea[name="intakeText"]');
  if (input) input.focus();
}

function openTargetConfirm(result, previous) {
  const draft = (result && result.draft) || {};
  const missing = arr(result && result.missing);
  const warnings = arr(result && result.warnings);
  const form = h('form', { class: 'settings-form', attrs: { id: 'target-form' } });
  const summary = div('intake-summary',
    h('p', { class: 'intake-title', text: missing.length
      ? `已自动补全；还需确认：${missing.map((item) => ({ brand: '品牌', model: '型号', version: '版本' }[item] || item)).join('、')}`
      : '已自动补全，请确认后建档' }),
    warnings.length ? h('ul', { class: 'intake-warnings' }, ...warnings.map((item) => h('li', { text: str(item) }))) : null,
    h('p', { class: 'dim', text: `${str(result && result.source, 'heuristic').startsWith('llm')
      ? `模型解析：${str(result && result.model, 'LLM')}`
      : str(result && result.source) === 'heuristic-fallback' ? '模型失败，已回退规则' : '规则解析'}`
      + ` · 识别把握度 ${Math.round((numOrNull(result && result.confidence) || 0) * 100)}% · 可手动修改` }));
  form.append(summary,
    div('form-grid grid-2',
      field('品牌（必填）', textInput('brand', str(draft.brand), 'ASUSTOR')),
      field('型号', textInput('model', str(draft.model), 'AS6704T')),
      field('版本', textInput('version', str(draft.version), 'ADM 4.2.5')),
      field('制品目录', textInput('artifactsDir', str(draft.artifactsDir), 'D:\\fw\\as6704t')),
      field('二进制 / IDB', textInput('binaryPath', str(draft.binaryPath), 'D:\\fw\\as6704t\\httpd'), '可选；启用 IDA')),
    field('备注', textareaInput('notes', str(draft.notes), '自动记录原始描述，可删改')),
    formErrorNode());
  wireForm(form, '确认建档', '建档中…', async (data) => {
    const brand = str(data.get('brand')).trim();
    if (!brand) throw new Error('品牌必填');
    const res = await api('/api/targets', {
      method: 'POST',
      body: {
        brand,
        model: str(data.get('model')).trim(),
        version: str(data.get('version')).trim(),
        notes: str(data.get('notes')).trim(),
        artifactsDir: str(data.get('artifactsDir')).trim(),
        binaryPath: str(data.get('binaryPath')).trim(), }, });
    store.targets = arr(res && res.targets);
    if (!store.targets.length && res && res.target && typeof res.target === 'object') store.targets = [res.target];
    store.activeTargetId = str(res && res.activeTargetId) || str(res && res.target && res.target.id) || store.activeTargetId;
    resetEngagement();
    closeModal();
    render();
    showToast('已建档，点『开始侦察』', 'ok'); const latest = latestEngagement(activeTarget());
    if (latest) await loadEngagement(str(latest.id));
    render(); });
  const back = h('button', { class: 'btn ghost', attrs: { type: 'button' } }, '重新描述');
  back.addEventListener('click', () => { closeModal(); openNewTarget(previous); });
  mountModal({
    title: '确认目标信息',
    subtitle: '系统已从描述中抽取字段；缺的可以补，错的可以改。',
    body: form,
    footer: [back, actionBtn('btn ghost', 'close-modal', null, '取消'),
      h('button', { class: 'btn primary', attrs: { type: 'submit', form: 'target-form' } }, '确认建档')],
    previous, });
  const brandInput = form.querySelector('input[name="brand"]');
  if (brandInput) brandInput.focus();
}

function openNewEngagement(trigger) {
  const previous = trigger || document.activeElement; const target = activeTarget();
  if (!target) {
    showToast('请先建立分析目标', 'err');
    openNewTarget(previous); return; }
  const form = h('form', { class: 'settings-form', attrs: { id: 'engagement-form' } });
  form.append(formSection('推进模式',
    radioCards('mode', [{ value: 'auto', label: '自动推进', note: '按关卡自动执行' }, { value: 'manual', label: '手动确认', note: '每阶段人工继续' }], 'auto'),
    span('field-hint', `目标：${str(target.brand, '未命名')}${target.version ? ` · ${str(target.version)}` : ''}`), formErrorNode()));
  wireForm(form, '创建任务', '创建中…', async (data) => {
    const mode = str(data.get('mode'), 'auto') || 'auto'; const res = await api('/api/engagements', { method: 'POST', body: { targetId: str(target.id), mode } });
    const view = normalizeView(res);
    store.ui.tab = 'commander';
    closeModal();
    if (view) {
      applyView(view);
      await refreshTargets();
      if (store.engagementId) stream.connect(store.engagementId); } else {
      await refreshTargets(); const latest = latestEngagement(activeTarget());
      if (latest) await loadEngagement(str(latest.id)); }
    showToast('任务已创建，输入指令或点『开始侦察』', 'ok');
    render(); });
  mountModal({
    title: '新建任务', subtitle: '任务是编排的基本单位，创建后自动进入指挥官。', body: form,
    footer: [actionBtn('btn ghost', 'close-modal', null, '取消'),
      h('button', { class: 'btn primary', attrs: { type: 'submit', form: 'engagement-form' } }, '创建任务')],
    previous, narrow: true, }); }
async function refreshTargets() {
  try {
    const data = await api('/api/targets');
    if (data && Array.isArray(data.targets)) {
      store.targets = arr(data.targets);
      if (data.activeTargetId) store.activeTargetId = str(data.activeTargetId); } } catch {
    // 目标列表只是导航缓存，失败不影响主视图。
  } }
function openGateForce(gateId) {
  const gate = mergedGates(store.view).find((item) => str(item.id) === str(gateId));
  if (!gate) return; const previous = document.activeElement; const reason = textareaInput('', '', '说明人工核对的过程与放行原因（写入审计）'); const errorEl = formErrorNode();
  const body = div('', h('p', { class: 'empty-text', text: `将跳过「${str(gate.id)} ${str(gate.name)}」的关卡校验并写入审计。请确认已经人工核对过证据链。` }),
    field('放行原因', reason), errorEl); const confirmBtn = h('button', { class: 'btn danger', attrs: { type: 'button' } }, '确认放行');
  confirmBtn.addEventListener('click', async () => {
    const text = reason.value.trim();
    errorEl.hidden = true;
    if (!text) { errorEl.textContent = '请填写放行原因'; errorEl.hidden = false; return; }
    confirmBtn.disabled = true;
    confirmBtn.textContent = '处理中…';
    setBusy('gate.force', true);
    try {
      const res = await api(`/api/engagements/${encodeURIComponent(store.engagementId)}/command`, {
        method: 'POST', body: { action: 'gate.force', params: { gate: str(gate.id), reason: text } }, });
      if (res && res.view) applyView(res.view);
      closeModal();
      showToast(`已人工放行 ${str(gate.id)}`, 'ok');
      render(); } catch (error) {
      errorEl.textContent = error.message;
      errorEl.hidden = false;
      confirmBtn.disabled = false;
      confirmBtn.textContent = '确认放行'; } finally {
      setBusy('gate.force', false); } });
  mountModal({
    title: `人工放行 ${str(gate.id)}`, subtitle: '破坏性操作，需要二次确认', body,
    footer: [actionBtn('btn ghost', 'close-modal', null, '取消'), confirmBtn], previous, narrow: true, });
  reason.focus(); }

/* ---------- 19. 数据动作 ---------- */
function setTab(tabId) {
  if (!TABS.some((tab) => tab.id === tabId)) return;
  store.ui.tab = tabId;
  store.ui.drawer = false;
  try {
    const url = new URL(window.location.href);
    url.searchParams.set('tab', tabId);
    window.history.replaceState(null, '', url);
  } catch { /* file:// 等环境忽略 */ }
  render();
  setTimeout(() => {
    const active = dom.tabs ? dom.tabs.querySelector(`[data-action="tab"][data-arg="${tabId}"]`) : null;
    if (active) active.focus({ preventScroll: true }); }, 0); }
async function selectTarget(targetId) {
  store.activeTargetId = str(targetId);
  store.ui.drawer = false; const target = activeTarget(); const latest = target ? latestEngagement(target) : null;
  if (latest) await loadEngagement(str(latest.id));
  else resetEngagement();
  render(); }
async function selectEngagement(engagementId) {
  if (!engagementId) return;
  store.ui.drawer = false;
  if (str(engagementId) === str(store.engagementId) && store.view) { render(); return; }
  await loadEngagement(str(engagementId)); }
function resetEngagement() {
  store.engagementId = null;
  store.view = null;
  resetReportCache();
  stream.close();
  render(); }
async function loadEngagement(engagementId) {
  if (!engagementId) { resetEngagement(); return; }
  store.engagementId = str(engagementId);
  store.view = null;
  resetReportCache();
  render();
  stream.connect(store.engagementId);
  try {
    // 先拉轻量视图让界面立刻可用，再后台补完整视图（链的传播路径/证据）
    const data = await api(`/api/engagements/${encodeURIComponent(store.engagementId)}/view?compact=1`);
    if (str(engagementId) !== str(store.engagementId)) return;
    applyView(data);
    refreshViewFull();
  } catch (error) {
    showError(`加载任务失败：${error.message}`);
    stream.close(); } finally {
    render(); } }
function applyView(raw) {
  const before = viewKey(); const view = normalizeView(raw);
  store.view = view;
  if (view && view.engagement.id) store.engagementId = view.engagement.id;
  if (viewKey() !== before) {
    resetReportCache();
    // 换了目标/会话：所有 tab 的 DOM 缓存都失效
    store.ui.panelCache = {};
  }
  render(); return view; }
async function controlEngagement(action) {
  const id = store.engagementId;
  if (!id) return;
  setBusy(action, true);
  render();
  try {
    const res = await api(`/api/engagements/${encodeURIComponent(id)}/${action}`, { method: 'POST' });
    applyView(res && res.view ? res.view : res);
    showToast(action === 'pause' ? '任务已暂停' : action === 'resume' ? '任务已继续' : '任务已启动', 'ok'); } catch (error) {
    showError(error.message); } finally {
    setBusy(action, false);
    render(); } }
async function runCommand(action, params = {}) {
  const id = store.engagementId;
  if (!id || !store.view) return false;
  setBusy(action, true);
  render();
  try {
    const res = await api(`/api/engagements/${encodeURIComponent(id)}/command`, { method: 'POST', body: { action, params } });
    if (res && res.ok === false) { showError((res.error && res.error.message) || '指令未执行'); return false; }
    if (res && res.view) applyView(res.view);
    else refreshView(); return true; } catch (error) {
    showError(error.message); return false; } finally {
    setBusy(action, false);
    render(); } }
async function sendMessage() {
  const id = store.engagementId; const text = str(store.ui.draft).trim();
  if (!id || !text || store.ui.sending) return;
  store.ui.sending = true;
  store.ui.draft = '';
  render();
  try {
    const res = await api(`/api/engagements/${encodeURIComponent(id)}/message`, { method: 'POST', body: { text } });
    if (res && res.view) applyView(res.view);
    else {
      if (res && res.message && store.view) store.view.messages = arr(store.view.messages).concat([res.message]);
      refreshView(); } } catch (error) {
    store.ui.draft = text;
    showError(error.message); } finally {
    store.ui.sending = false;
    render();
    setTimeout(() => {
      const composer = dom.panel && dom.panel.querySelector('[data-focus-key="composer"]');
      if (composer) composer.focus({ preventScroll: true }); }, 0); } }
// 轮询只拉轻量视图（链的传播路径/证据不传），把上次的详情合并回来，
// 这样 SSE 每几秒刷新一次也不会在浏览器里反复解析 1.3MB JSON。
function mergeCompactView(full, compact) {
  const prev = new Map(arr(full && full.chains).map((c) => [str(c.id), c]));
  const chains = arr(compact.chains).map((c) => {
    const old = prev.get(str(c.id)) || {};
    const steps = arr(c.steps).length ? c.steps : arr(old.steps);
    return Object.assign({}, old, c, {
      steps,
      evidence: arr(c.evidence).length ? c.evidence : arr(old.evidence),
      audits: arr(c.audits).length ? c.audits : arr(old.audits),
      narrative: str(c.narrative) || str(old.narrative),
      sanitizers: arr(old.sanitizers),
      cveOverlap: arr(old.cveOverlap),
      emulation: old.emulation || {},
      notes: str(c.notes) || str(old.notes) });
  });
  return Object.assign({}, compact, { chains });
}
async function refreshView() {
  const id = store.engagementId;
  if (!id) return;
  try {
    const data = await api(`/api/engagements/${encodeURIComponent(id)}/view?compact=1`);
    if (str(id) === str(store.engagementId)) {
      applyView(store.view ? mergeCompactView(store.view, data) : data);
    } } catch {
    // 单次拉取失败交给 SSE 重连与下一轮刷新处理。
  } }
async function refreshViewFull() {
  // 轮询走的是轻量视图；需要链的传播路径/证据时再拉一次完整视图。
  const id = store.engagementId;
  if (!id) return null;
  try {
    const data = await api(`/api/engagements/${encodeURIComponent(id)}/view`);
    if (str(id) === str(store.engagementId)) { applyView(data); return store.view; }
    return null; } catch { return null; } }
function toggleExpanded(key) {
  if (store.ui.expanded.has(key)) store.ui.expanded.delete(key);
  else store.ui.expanded.add(key);
  render(); }

/* ---------- 20. SSE ---------- */
const stream = {
  source: null, id: null, attempt: 0, timer: null, refreshTimer: null, refreshDueAt: 0, closed: true,
  connect(id) {
    if (!id) { this.close(); return; }
    try {
      if (new URLSearchParams(window.location.search).get('noStream') === '1') {
        setConn('static'); return;
      }
    } catch { /* 忽略 */ }
    if (this.id === id && this.source) return;
    this.close();
    this.id = id;
    this.closed = false;
    this.attempt = 0;
    this.open(); },
  open() {
    if (this.closed || !this.id) return; let source;
    try { source = new EventSource(`/api/engagements/${encodeURIComponent(this.id)}/stream`); }
    catch { this.scheduleReconnect(); return; }
    this.source = source;
    source.onopen = () => { this.attempt = 0; setConn('live'); };
    source.onmessage = (event) => this.handle(event.data);
    source.addEventListener('snapshot', (event) => this.handle(event.data));
    source.onerror = () => this.scheduleReconnect(); },
  handle(raw) {
    let event;
    try { event = JSON.parse(raw); } catch { return; }
    if (!event || typeof event !== 'object') return; const type = str(event.type); const payload = event.payload !== undefined ? event.payload : event.data;
    if (type === 'snapshot') {
      const view = normalizeView(payload) || normalizeView(event);
      if (view) {
        applyView(view);
        if (store.engagementId) this.id = store.engagementId; }
      return; }
    highlightEvent(type, payload);
    if (type === 'log') return;
    if (type === 'metrics.updated') { updateMetrics(payload); return; }
    const tab = str(store.ui.tab);
    if (type === 'message.created') { if (tab === 'commander') this.scheduleRefresh(250); return; }
    if (type.startsWith('task.') || type.startsWith('agent.')) {
      if (tab === 'workflow') this.scheduleRefresh(700);
      return; }
    if (type.startsWith('chain.') || type === 'score.updated') {
      if (tab === 'ledger' || tab === 'scorecard') this.scheduleRefresh(700);
      return; }
    if (type === 'audit.created' || type === 'finding.created') {
      if (tab === 'audit' || tab === 'report') this.scheduleRefresh(700);
      return; }
    if (type === 'engagement.phase' || type === 'engagement.status' || type === 'gate.updated') {
      this.scheduleRefresh(350); return; }
    this.scheduleRefresh(1200); },
  scheduleRefresh(delay = 900) {
    // 关键：不要每次事件都 clearTimeout 重排——持续有事件时定时器会被无限推迟，
    // 界面就会"卡住不动、几秒后猛地跳一下"。改成"首事件定窗、最多等 1.6s 必刷"。
    const now = performance.now();
    if (!this.refreshTimer) {
      this.refreshFirstAt = now;
      this.refreshDueAt = now + delay;
      this.refreshTimer = setTimeout(() => this.flushRefresh(), delay);
      return; }
    if (now - (this.refreshFirstAt || now) > 1600) {
      clearTimeout(this.refreshTimer);
      this.refreshTimer = setTimeout(() => this.flushRefresh(), 60); } },
  flushRefresh() {
    this.refreshTimer = null;
    this.refreshFirstAt = 0;
    this.refreshDueAt = 0;
    if (!canAutoRefresh()) { this.scheduleRefresh(700); return; }
    refreshView(); },
  scheduleReconnect() {
    if (this.closed) return;
    if (this.source) {
      try { this.source.close(); } catch { /* 忽略 */ }
      this.source = null; }
    clearTimeout(this.timer);
    this.attempt += 1;
    setConn('reconnecting', this.attempt);
    this.timer = setTimeout(() => this.open(), Math.min(1000 * (2 ** (this.attempt - 1)), 8000)); },
  close() {
    this.closed = true;
    clearTimeout(this.timer);
    clearTimeout(this.refreshTimer);
    this.timer = null;
    this.refreshTimer = null;
    if (this.source) {
      try { this.source.close(); } catch { /* 忽略 */ }
      this.source = null; }
    this.id = null;
    this.attempt = 0;
    if (store.ui.conn !== 'idle') setConn('idle'); }, };
function setConn(state, attempt = 0) {
  if (store.ui.conn === state && store.ui.reconnectAttempt === attempt) return;
  store.ui.conn = state;
  store.ui.reconnectAttempt = attempt;
  render(); }
let lastInteractionAt = 0;
function canAutoRefresh() {
  if (modalState) return false;
  const active = document.activeElement;
  if (active && ['INPUT', 'TEXTAREA', 'SELECT'].includes(active.tagName)) return false;
  if (Date.now() - lastInteractionAt < 1200) return false;
  return true; }
function highlightEvent(type, payload) {
  const data = payload && typeof payload === 'object' ? payload : {}; const keys = [];
  // 只有“新建”才闪；updated/status 每几百毫秒一次，闪起来就是频闪
  if (!/\.created$/.test(type) && type !== 'audit.created') return;
  if (type.startsWith('task.')) keys.push(`task:${str(data.taskId || data.id)}`);
  else if (type.startsWith('agent.')) keys.push(`agent:${str(data.agentId || data.id)}`);
  else if (type.startsWith('chain.')) keys.push(`chain:${str(data.chainId || data.id)}`);
  else if (type === 'audit.created') keys.push(`audit:${str(data.auditId || data.id)}`); const now = Date.now(); let added = false;
  for (const key of keys) if (key.length > 6) { store.ui.flash.set(key, now); added = true; }
  if (!added) return;
  render();
  setTimeout(() => {
    let changed = false;
    for (const [key, at] of Array.from(store.ui.flash)) if (now - at >= 800) { store.ui.flash.delete(key); changed = true; }
    if (changed) render();
  }, 900); }

/* ---------- 21. 事件绑定 ---------- */
function onDocumentClick(event) {
  const target = event.target; const node = target && typeof target.closest === 'function' ? target.closest('[data-action]') : null;
  if (!node || node.disabled) return; const action = node.dataset.action; const arg = node.dataset.arg;
  // 用户主动交互必须立即重绘（签名可能没变，比如展开/折叠）
  store.ui.forceRender = true;
  switch (action) {
    case 'toggle-drawer': store.ui.drawer = !store.ui.drawer; render(); break;
    case 'toggle-nav': store.ui.navCollapsed = !store.ui.navCollapsed; render(); break;
    case 'ledger-more': store.ui.ledgerShown = (numOrNull(store.ui.ledgerShown) || 200) + 300;
      store.ui.forceRender = true; render(); break;
    case 'ledger-group': {
      const groups = store.ui.ledgerGroups || (store.ui.ledgerGroups = new Set());
      const id = str(arg);
      if (groups.has(id)) groups.delete(id); else groups.add(id);
      store.ui.forceRender = true; render(); break; }
    case 'toggle-theme': setTheme(store.ui.theme === 'dark' ? 'light' : 'dark'); break;
    case 'open-settings': openSettings(node); break;
    case 'apply-model': applyModelSelection(); break;
    case 'new-target': openNewTarget(node); break;
    case 'new-engagement': openNewEngagement(node); break;
    case 'select-target': selectTarget(arg); break;
    case 'open-engagement': selectEngagement(arg); break;
    case 'tab': setTab(arg); break;
    case 'pano-kind': panoramaState().kind = String(arg || 'all'); panoramaState().loaded = false; loadPanorama(true); break;
    case 'pano-mode': panoramaState().mode = String(arg || 'c'); store.ui.forceRender = true; render(); break;
    case 'pano-full': panoramaState().fullText = true; store.ui.forceRender = true; render(); break;
    case 'pano-more': panoramaState().limit = Math.min(3000, (panoramaState().limit || 400) + 800); panoramaState().loaded = false; loadPanorama(true); break;
    case 'pano-open': openProjectFile(String(arg || '')); break;
    case 'toggle-task': toggleExpanded(`task:${arg}`); break;
    case 'toggle-chain': toggleExpanded(`chain:${arg}`); break;
    case 'wf-filter': store.ui.wfFilter = arg; render(); break;
    case 'ledger-reset': store.ui.ledgerFilter = 'all'; render(); break;
    case 'quick-command': if (hasEngagement()) runCommand(arg); break;
    case 'intent': if (hasEngagement()) runCommand(arg); break;
    case 'send-message': sendMessage(); break;
    case 'dismiss-error': store.ui.error = null; render(); break;
    case 'retry-boot': store.ui.bootError = null; boot(); break;
    case 'start': case 'pause': case 'resume': controlEngagement(action); break;
    case 'phase.advance': runCommand('phase.advance'); break;
    case 'gate-force': openGateForce(arg); break;
    case 'ida-check': checkIda(); break;
    case 'close-modal': closeModal(); break;
    case 'report-build': runCommand('report.build'); break;
    case 'report-retry': reloadReport(); break;
    case 'copy-summary': copySummary(); break;
    default: break; } }
async function checkIda() {
  try {
    const status = await api('/api/ida/status?refresh=1');
    const line = document.querySelector('#ida-status-line');
    if (line) line.textContent = `${status.ready ? '就绪' : '未就绪'} · ${str(status.message, '')}`;
    showToast((status.ready ? 'IDA 可用：' : 'IDA 未就绪：') + str(status.message, ''),
      status.ready ? 'ok' : 'warn');
  } catch (error) { showToast(str(error && error.message, '检测失败'), 'err'); } }

function onDocumentInput(event) {
  const target = event.target;
  if (!target || !target.dataset) return;
  if (target.dataset.input === 'code-fn-search') {
    const state = codeState();
    state.fnQuery = str(target.value);
    clearTimeout(state._fnTimer);
    state._fnTimer = setTimeout(() => { loadFileFunctions(true); }, 250);
    return; }
  if (target.dataset.input !== 'pano-search') return;
  const state = panoramaState();
  state.query = str(target.value);
  clearTimeout(state._timer);
  state._timer = setTimeout(() => { state.loaded = false; loadPanorama(true); }, 300); }
function onDocumentChange(event) {  const target = event.target;
  if (!target || !target.dataset || !target.dataset.change) return;
  if (target.dataset.change === 'ledger-filter') { store.ui.ledgerFilter = str(target.value, 'all'); render(); }
  else if (target.dataset.change === 'ledger-sort') { store.ui.ledgerSort = str(target.value, 'score'); render(); }
  else if (target.dataset.change === 'model-provider') { syncModelOptions(str(target.value)); } }
function onGlobalKeydown(event) {
  if (event.key !== 'Escape' || modalState) return;
  if (store.ui.drawer) { store.ui.drawer = false; render(); } }
function onTabKeydown(event) {
  if (!['ArrowRight', 'ArrowLeft', 'Home', 'End'].includes(event.key)) return;
  event.preventDefault(); const index = TABS.findIndex((tab) => tab.id === store.ui.tab); let next = index;
  if (event.key === 'ArrowRight') next = (index + 1) % TABS.length;
  else if (event.key === 'ArrowLeft') next = (index - 1 + TABS.length) % TABS.length;
  else if (event.key === 'Home') next = 0;
  else if (event.key === 'End') next = TABS.length - 1;
  setTab(TABS[next].id); }
let eventsBound = false;
function bindGlobalEvents() {
  if (eventsBound) return;
  eventsBound = true;
  document.addEventListener('click', onDocumentClick);
  document.addEventListener('change', onDocumentChange);
  document.addEventListener('input', onDocumentInput);
  document.addEventListener('pointerdown', () => { lastInteractionAt = Date.now(); }, true);
  document.addEventListener('keydown', () => { lastInteractionAt = Date.now(); }, true);
  document.addEventListener('keydown', onGlobalKeydown);
  if (dom.tabs) dom.tabs.addEventListener('keydown', onTabKeydown);
  if (dom.backdrop) dom.backdrop.addEventListener('click', () => { store.ui.drawer = false; render(); });
  window.addEventListener('resize', () => {
    if (window.innerWidth > 900 && store.ui.drawer) { store.ui.drawer = false; render(); } }); }

/* ---------- 22. 主题与启动 ---------- */
function loadTheme() {
  try { return localStorage.getItem(THEME_KEY) === 'light' ? 'light' : 'dark'; } catch { return 'dark'; } }
function setTheme(theme) {
  store.ui.theme = theme;
  document.documentElement.dataset.theme = theme;
  try { localStorage.setItem(THEME_KEY, theme); } catch { /* 忽略 */ }
  render(); }
function initDom() {
  dom.topbar = document.getElementById('topbar');
  dom.banners = document.getElementById('banners');
  dom.sidebar = document.getElementById('sidebar');
  dom.tabs = document.getElementById('tabs');
  dom.panel = document.getElementById('panel');
  dom.toast = document.getElementById('toast-host');
  dom.modal = document.getElementById('modal-host');
  dom.backdrop = document.getElementById('drawer-backdrop'); }
let booting = false;
function tabFromUrl() {
  try {
    const value = new URLSearchParams(window.location.search).get('tab');
    return TABS.some((tab) => tab.id === value) ? value : null;
  } catch { return null; } }
async function boot() {
  if (booting) return;
  booting = true;
  initDom();
  bindGlobalEvents();
  store.ui.theme = loadTheme();
  const linkedTab = tabFromUrl();
  if (linkedTab) store.ui.tab = linkedTab;
  document.documentElement.dataset.theme = store.ui.theme;
  render();
  try {
    const results = await Promise.allSettled([api('/api/targets'), api('/api/settings')]);
    if (results[1].status === 'fulfilled' && results[1].value) store.settings = results[1].value;
    if (results[0].status === 'fulfilled') {
      const data = results[0].value || {};
      store.targets = arr(data.targets);
      store.activeTargetId = str(data.activeTargetId) || (store.targets[0] ? str(store.targets[0].id) : null);
      try {
        const wanted = new URLSearchParams(window.location.search).get('target');
        if (wanted && store.targets.some((item) => str(item.id) === str(wanted))) store.activeTargetId = str(wanted);
      } catch { /* 忽略 */ } } else {
      store.ui.bootError = '无法加载目标列表：后端未响应或 /api 不可达。界面以空状态显示。'; }
    render(); const target = activeTarget(); const latest = target ? latestEngagement(target) : null;
    if (latest) await loadEngagement(str(latest.id));
    else resetEngagement(); } catch (error) {
    store.ui.bootError = str(error && error.message, '启动失败'); } finally {
    booting = false;
    render();
    try {
      const params = new URLSearchParams(window.location.search);
      const tabParam = params.get('tab');
      if (tabParam && TABS.some((item) => item.id === tabParam)) { store.ui.tab = tabParam; render(); }
      if (params.get('newTarget') === '1') openNewTarget();
      else if (params.get('settings') === '1') openSettings();
    } catch { /* 忽略 */ }
  } }

/* ---------- 15. 代码视图（IDA 风格：伪代码 / 汇编 / 控制图） ---------- */
const CODE_MODES = [{ id: 'pseudo', label: '伪代码' }, { id: 'asm', label: '汇编' }, { id: 'cfg', label: '控制图' }];
function codeState() {
  if (!store.code) store.code = {
    chainId: null, file: '', name: '', mode: 'pseudo',
    data: null, loading: false, error: null, xrefs: false, selected: '', search: null,
    fileFunctions: [], fnQuery: '', fnLoading: false, fnFile: '', sideTab: 'chain',
    fnTotal: 0, fnLimit: 1500 };
  return store.code; }
function loadFileFunctions(force) {
  // 当前文件里的全部函数：可以逐个点开。默认 1500 条，剩下的用"加载更多"补，
  // 不再固定截在 600 条还不给提示。
  const state = codeState(); const eid = codeEid();
  if (!eid || !state.file) return;
  if (!force && state.fnFile === state.file && state.fileFunctions.length) return;
  state.fnFile = state.file; state.fnLoading = true;
  const limit = Math.max(1500, state.fnLimit || 1500);
  const q = new URLSearchParams({ file: state.file, q: state.fnQuery || '', limit: String(limit) });
  api(`/api/engagements/${eid}/functions?${q.toString()}`, { timeout: 30000 })
    .then((data) => {
      state.fileFunctions = arr(data.functions);
      state.fnTotal = numOrNull(data.total) || state.fileFunctions.length;
      state.fnLimit = limit;
    })
    .catch(() => { state.fileFunctions = []; })
    .finally(() => { state.fnLoading = false; store.ui.forceRender = true; render(); }); }
function codeAutoPick() {
  // 进代码页时没选函数，就自动挑第一条链的首个 file+fn，别让用户面对空白页。
  // 支持 ?chain=<id> 直接定位到某条链（深链接、排查时用）。
  // 用户刚点了某条链（pendingChain）时不要抢：那条链正等着完整视图刷新。
  const state = codeState();
  if (state.name || state.loading || state.pendingChain) return false;
  const chains = arr(store.view && store.view.chains);
  let wanted = '';
  try { wanted = str(new URLSearchParams(window.location.search).get('chain')); } catch (error) { wanted = ''; }
  const ordered = wanted
    ? [...chains.filter((chain) => str(chain.id) === wanted),
      ...chains.filter((chain) => str(chain.id) !== wanted)]
    : chains;
  for (const chain of ordered) {
    for (const step of arr(chain.steps)) {
      if (str(step.file) && str(step.fn)) {
        state.chainId = str(chain.id);
        codeLoad(str(step.file), str(step.fn));
        return true; } } }
  return false; }
function codeEid() { return store.view ? store.view.engagement.id : null; }
async function codeLoad(file, name) {
  const state = codeState(); const eid = codeEid();
  if (!eid || !name) return;
  state.file = str(file, state.file); state.name = str(name, state.name);
  state.loading = true; state.error = null;
  store.ui.forceRender = true;  // 进入 loading 态必须立刻可见
  render();
  try {
    const q = new URLSearchParams({ file: state.file, name: state.name });
    state.data = await api(`/api/engagements/${eid}/code?${q.toString()}`, { timeout: 40000 });
  } catch (error) { state.error = error.message || '加载失败'; }
  state.loading = false;
  // 关键：数据到了必须强制重绘。签名里的 name/file 在请求前就设好了，
  // 第二次 render 签名不变会被直接跳过——表现就是"点了链没反应，再点一下选项卡才出来"。
  store.ui.forceRender = true;
  render(); }
async function codeAnnotate(kind) {
  const state = codeState(); const eid = codeEid();
  if (!eid || !state.name) return;
  const label = kind === 'alias' ? '函数重命名（n）' : '注释（/）';
  const current = kind === 'alias' ? str(state.data && state.data.alias) : str(state.data && state.data.comment);
  const value = window.prompt(label, current);
  if (value === null) return;
  try {
    await api(`/api/engagements/${eid}/code/annotate`, { method: 'POST', body: {
      file: state.file, name: state.name,
      alias: kind === 'alias' ? value : str(state.data && state.data.alias),
      comment: kind === 'comment' ? value : str(state.data && state.data.comment) } });
    await codeLoad(state.file, state.name);
    showToast(kind === 'alias' ? `已重命名：${value}` : '已保存注释', 'ok');
  } catch (error) { showError(error.message || '保存失败'); } }
function codeChainList(state) {
  const chains = arr(store.view.chains).slice().sort((a, b) => (numOrNull(b.score && b.score.total) || 0) - (numOrNull(a.score && a.score.total) || 0));
  const side = div('code-side', div('code-side-head', span('', '漏洞链'), span('card-sub', String(chains.length))));
  if (!chains.length) { side.append(div('code-side-empty', '还没有候选链；等 marker 建链后这里会出现。')); return side; }
  // 链多的时候必须能滚：外层 overflow:hidden 只负责裁圆角，滚动交给这个列表
  const list = div('code-side-list');
  for (const chain of chains) {
    const active = state.chainId === chain.id;
    const node = h('button', { class: `code-chain${active ? ' active' : ''}`, attrs: { type: 'button' },
      dataset: { action: 'code-chain', chain: chain.id } },
      span('code-chain-title', str(chain.title).slice(0, 70)),
      div('code-chain-meta', vulnTag(chain), authTag(chain), scopeTag(chain), span('tag', str(chain.goal || '目标?')), span('tag tone-muted', CHAIN_STATUS[chain.status] || str(chain.status)),
        chain.score ? span('tag tone-info', String(chain.score.total)) : null));
    list.append(node); }
  side.append(list);
  return side; }
function codeChainBrief(state) {
  // 漏洞链说明：传播路径 + 漏洞原理 + 危害，放在最前面，先看结论再看代码
  const chain = arr(store.view.chains).find((item) => item.id === state.chainId);
  if (!chain) return null;
  const narration = str(chain.narrative, '');
  if (!narration) return null;
  const box = div(`chain-brief${store.ui.briefExpanded ? ' expanded' : ''}`);
  box.append(div('chain-brief-head',
    span('chain-brief-title', '漏洞链说明'),
    vulnTag(chain),
    authTag(chain),
    span('chain-brief-status', str(chain.statusLabel, str(chain.status))),
    chain.score && numOrNull(chain.score.total) !== null
      ? span('chain-brief-score', `${fmtScore(chain.score.total)} 分`) : null,
    actionBtn('btn small ghost chain-brief-toggle', 'code-brief-toggle', null,
      store.ui.briefExpanded ? '收起' : '展开')));
  box.append(div('chain-brief-text', narration));
  const src = str(chain.source, ''); const sink = str(chain.sink, '');
  if (str(chain.authEvidence)) {
    const meta = div('chain-brief-meta');
    meta.append(span('brief-kv', span('brief-k', '鉴权依据'),
      span('brief-v', str(chain.authEvidence).slice(0, 120)),
      authTag(chain)));
    box.append(meta);
  }
  if (src || sink) {
    const meta = div('chain-brief-meta');
    if (src) meta.append(span('brief-kv', span('brief-k', '入口'), span('brief-v', src.slice(0, 70))));
    if (sink) meta.append(span('brief-kv', span('brief-k', '汇点'), span('brief-v mono', sink.slice(0, 50))));
    box.append(meta);
  }
  // 校验点不再单独占一块：它和"途经函数"里的 校验 标签是同一批数据，
  // 合并在下面那条 jumpbar 的 chip 上展示，省一行高度。
  return box;
}
function codeFunctionList(state) {
  // 右侧下半区：当前文件里的全部函数，点一个就切过去
  const box = div('code-side code-fn-side');
  const total = numOrNull(state.fnTotal) || state.fileFunctions.length;
  const head = div('code-side-head',
    span('', `文件内函数 · ${fmtInt(state.fileFunctions.length)}${total > state.fileFunctions.length ? ' / ' + fmtInt(total) : ''}`),
    state.file ? span('card-sub', str(state.file).split('/').pop()) : null);
  box.append(head);
  const search = h('input', { class: 'select code-fn-search', attrs: {
    type: 'search', placeholder: '按函数名筛选…' },
    dataset: { input: 'code-fn-search' }, value: state.fnQuery });
  box.append(search);
  const list = div('code-side-list');
  if (state.fnLoading && !state.fileFunctions.length) list.append(div('code-side-empty', '正在读取函数清单…'));
  else if (!state.fileFunctions.length) list.append(div('code-side-empty', '这个文件还没有函数台账。'));
  else {
    for (const item of state.fileFunctions) {
      const active = str(item.name) === str(state.name);
      list.append(h('button', {
        class: `code-fn${active ? ' active' : ''}`, attrs: { type: 'button' },
        dataset: { action: 'code-jump', file: state.file, name: str(item.name) } },
        span('code-fn-name mono', str(item.name).slice(0, 42)),
        item.status === 'analyzed' ? span('tag tone-ok', '已分析') : null,
        item.addr ? span('code-fn-addr mono', str(item.addr)) : null));
    }
    if (total > state.fileFunctions.length) {
      list.append(actionBtn('btn small ghost code-fn-more', 'code-fn-more', null,
        `还有 ${fmtInt(total - state.fileFunctions.length)} 个，加载更多`));
    }
  }
  box.append(list);
  return box;
}

function codeJumpBar(state) {
  // 一条紧凑的行：途经函数 chip（含校验）在左，当前函数/文件/视图切换贴右
  const chain = arr(store.view.chains).find((item) => item.id === state.chainId);
  const bar = div('code-jumpbar');
  const chips = div('jump-chips');
  if (chain) {
    const raw = arr(chain.steps).filter((step) => str(step.file) && str(step.fn));
    // 同一条链里 input/propagate 常是同一个函数：去重后按"入口 → 传播 → 汇点"排开
    const seen = new Set();
    const steps = [];
    for (const step of raw) {
      const key = `${str(step.file)}|${str(step.fn)}`;
      if (seen.has(key)) continue;
      seen.add(key);
      steps.push(step);
    }
    const sanitizers = arr(chain.sanitizers);
    const usedSanitizers = new Set();
    const KIND_LABEL = { input: '入口', propagate: '传播', filter: '校验', sink: '汇点' };
    chips.append(span('jump-label', `途经函数 · ${steps.length}`));
    steps.forEach((step, index) => {
      const fn = str(step.fn);
      // 校验点按"同一函数"归位：地址不同也算这一步的校验，不能甩到行尾另起一个
      const mine = sanitizers.filter((s) => str(s.fn) === fn);
      mine.forEach((item) => usedSanitizers.add(item));
      const kind = str(step.kind, '');
      const isImport = !/^(sub_|[A-Za-z_])/.test(fn) || /^(fopen|open|rename|unlink|memcpy|system|popen|sprintf|strcpy|strcat|read|write|printf)$/i.test(fn);
      const active = state.file === str(step.file) && state.name === fn;
      const chip = h('button', {
        class: `jump-chip${active ? ' active' : ''}${kind === 'filter' ? ' is-filter' : ''}${isImport ? ' is-import' : ''}`,
        attrs: { type: 'button' },
        dataset: { action: 'code-jump', file: str(step.file), name: fn } },
        span('jump-index', String(index + 1)),
        span('jump-kind', KIND_LABEL[kind] || ''),
        span('jump-name', isImport ? `${fn}（库函数）` : fn));
      chip.title = [fn, str(step.note)].filter(Boolean).join('\n');
      if (mine.length) {
        const text = mine.map((item) => str(item.filter, '检查')).join('；');
        chip.append(span('jump-proc', '校验：' + text.slice(0, 40)));
        chip.title = mine.map((item) => `${str(item.filter)}${item.note ? ' — ' + str(item.note) : ''}`).join('\n');
        chip.classList.add('is-filter');
      }
      chips.append(chip);
    });
    // 完全挂不到任何步骤上的校验点（函数名对不上）才单独列一个
    for (const item of sanitizers) {
      if (usedSanitizers.has(item)) continue;
      const chip = h('button', {
        class: 'jump-chip is-filter', attrs: { type: 'button' },
        dataset: str(item.fn) ? { action: 'code-jump', file: str(item.file || state.file), name: str(item.fn) } : {} },
        span('jump-kind', '校验'),
        span('jump-name', str(item.fn, '?').slice(0, 30)),
        span('jump-proc', str(item.filter, '检查').slice(0, 30)));
      if (str(item.note)) chip.title = str(item.note);
      chips.append(chip);
    }
  }
  bar.append(chips);
  // 当前函数 + 文件 + 视图切换：并进这一条，代码区就能多出一整行高度
  const data = state.data || {};
  const current = str(data.alias) || str(state.name);
  const tabs = codeModeTabs(state);
  bar.append(div('jump-current',
    current ? span('jump-current-name mono', current) : null,
    current ? span('jump-current-file mono', str(data.file, state.file).replace(/^firmware\//, '')) : null,
    tabs));
  return bar; }
function codeEntryConditions(state) {
  // 进入条件已经内联进代码里（见 codePseudo 的注释行），这里只在没有代码时兜底提示
  const raw = state.data && state.data.entryConditions;
  const items = Array.isArray(raw) ? raw.map(String) : [];
  if (!items.length) return null;
  const box = div('code-cond');
  box.append(div('code-cond-head', span('', `进入条件 ${items.length} 条（已标在代码汇点前）`),
    span('code-cond-sub', '缺哪一条就是绕过点')));
  return box; }
function codeModeTabs(state) {
  // 只保留伪代码：汇编/控制图不再提供入口
  return null;
}
function codeAsm(state) {
  const data = state.data || {}; const disasm = data.disasm || {};
  if (!disasm.ok) return div('code-note', `反汇编不可用：${str(disasm.error, '未知原因')}`);
  const box = div('code-asm'); box.dataset.scrollKey = 'code-asm';
  for (const insn of arr(disasm.instructions)) {
    const isCall = insn.mnemonic === 'call'; const isJump = str(insn.mnemonic).startsWith('j');
    const row = div(`asm-row${state.selected === insn.addrHex ? ' active' : ''}${isCall ? ' call' : ''}${isJump ? ' jump' : ''}`,
      span('asm-addr', insn.addrHex), span('asm-bytes', insn.bytes), span('asm-text', insn.text));
    row.dataset.action = 'code-line'; row.dataset.addr = insn.addrHex;
    const target = isCall ? str(insn.call) : (isJump ? str(insn.jump) : '');
    if (target && target.startsWith('<')) {
      const fnName = target.replace(/^<|>$/g, '').split('+')[0].split('@')[0];
      const link = span('asm-target', fnName);
      link.dataset.action = 'code-open-name'; link.dataset.name = fnName;
      row.append(link); }
    box.append(row); }
  return box; }
function codePseudo(state) {
  const data = state.data || {};
  // 注意：arr() 会过滤掉非对象元素，而 pseudocode 是字符串数组——用它会被清空，
  // 于是明明有 45 行伪代码却显示"缺少反汇编结果"。
  const annotated = Array.isArray(data.beautified) && data.beautified.length
    ? data.beautified.map((line) => String(line)) : null;
  const plain = Array.isArray(data.pseudocode)
    ? data.pseudocode.map((line) => String(line)) : [];
  // 成稿只有一两行（pipeline 后来覆盖过）时，宁可展示完整伪代码
  const lines = annotated && annotated.length >= plain.length ? annotated : plain;
  const taintExprs = (Array.isArray(data.taint) ? data.taint : [])
    .map((t) => ({ expr: str(t.expr), why: str(t.why) })).filter((t) => t.expr);
  const box = div('code-pseudo'); box.dataset.scrollKey = 'code-pseudo';
  // 数据来源必须写清楚：Hex-Rays 是真反编译，objdump 只是猜的
  const source = str(data.pseudoSource, '');
  if (source === 'annotated') box.append(div('code-src tone-ok', `✅ 分析者整理版 · ${str(data.pseudoNote)}`));
  else if (source === 'hexrays') box.append(div('code-src tone-ok', `Hex-Rays 反编译（IDA）${str(data.pseudoNote) ? ' · ' + str(data.pseudoNote) : ''}`));
  else if (source === 'objdump') box.append(div('code-src tone-warn', `⚠ ${str(data.pseudoNote, '由 objdump 汇编推导，非真实伪代码')}`));
  if (str(data.reviewSummary)) box.append(div('code-review-summary', `// ${str(data.reviewSummary)}`));
  if (str(data.libNote)) {
    // 库函数之前已经有人分析过：直接把结论摆出来，不用再看仓库里的重复推导
    box.append(div('code-lib-note', span('code-lib-tag', '库函数已有分析'),
      span('', str(data.libNote))));
  }
  if (taintExprs.length) {
    const legend = div('taint-legend', span('taint-legend-title', `污点参数 ${taintExprs.length} 处`));
    for (const t of taintExprs) {
      legend.append(div('taint-item', h('mark', { class: 'taint-mark', text: t.expr }),
        t.why ? span('taint-why', t.why) : null));
    }
    box.append(legend); }
  if (!lines.length) {
    if (source === 'import') {
      const box2 = div('code-import');
      box2.append(div('code-import-title', `标准库函数 ${str(data.symbol, state.name)}（libc · PLT）`));
      box2.append(div('code-import-note', str(data.note)));
      const sites = Array.isArray(data.callSites) ? data.callSites : [];
      if (sites.length) {
        box2.append(div('code-import-sub', `被 ${sites.length} 处调用，点进去看真实逻辑：`));
        for (const site of sites.slice(0, 8)) {
          box2.append(actionBtn('link-chip', 'code-open-name', str(site.func),
            span('mono', str(site.func)), span('chip-meta', str(site.callEa))));
        }
      }
      box.append(box2);
      return box; }
    // 没有伪代码：如果它是链的入口，就明确说"这是函数入口，给后续分析做预备"，
    // 再把调用关系摆出来，而不是甩一句"点上面「汇编」"（那个按钮已经没了）。
    const chain = arr(store.view && store.view.chains).find((item) => item.id === state.chainId);
    const entryStep = arr(chain && chain.steps).find((step) =>
      str(step.file) === str(state.file) && str(step.fn) === str(state.name));
    const isEntry = str(entryStep && entryStep.kind) === 'input';
    const panel = div('code-entry-panel');
    panel.append(div('code-entry-title',
      span('code-entry-tag', isEntry ? '函数入口' : '无伪代码'),
      span('mono', str(data.alias) || str(state.name)),
      span('code-entry-file mono', str(state.file).replace(/^firmware\//, ''))));
    panel.append(div('code-entry-note', isEntry
      ? '这是链路的入口函数，作为后续分析的起点：先确认它从哪取外部输入，再看它把数据交给谁。'
      : 'IDA 没有反编译这个函数，先把它的调用关系记下来，后续用被调用者补证据。'));
    if (str(data.libNote)) {
      panel.append(div('code-lib-note', span('code-lib-tag', '库函数已有分析'),
        span('', str(data.libNote))));
    }
    const xrefs = data.xrefs || {};
    const callers = arr(xrefs.callers);
    const callees = arr(xrefs.callees);
    if (callers.length) {
      const line = div('code-entry-xrefs', span('code-entry-k', `调用者 ${callers.length}`));
      for (const item of callers.slice(0, 8)) {
        line.append(h('button', {
          class: 'link-chip', attrs: { type: 'button' },
          dataset: { action: 'code-jump', file: str(state.file), name: str(item.fn) } },
          span('mono', str(item.fn)), span('chip-meta', str(item.ea))));
      }
      panel.append(line);
    }
    if (callees.length) {
      const line = div('code-entry-xrefs', span('code-entry-k', `被调用 ${callees.length}`));
      for (const item of callees.slice(0, 8)) {
        line.append(h('button', {
          class: 'link-chip', attrs: { type: 'button' },
          dataset: { action: 'code-jump', file: str(state.file), name: str(item.fn) } },
          span('mono', str(item.fn)), span('chip-meta', str(item.ea))));
      }
      panel.append(line);
    }
    box.append(panel);
    return box; }
  const comment = str(data.comment);
  if (comment) box.append(div('code-comment', `// 注释：${comment}`));
  // 原始伪代码 vs 整理版：默认给完整代码，只有原始伪代码太长（>200 行）才退回摘要，
  // 否则摘要省掉的分支会让人判断失真。
  const originalLines = Array.isArray(data.originalPseudocode)
    ? data.originalPseudocode.map((line) => String(line))
    : (typeof data.originalPseudocode === 'string' && data.originalPseudocode
      ? String(data.originalPseudocode).splitlines() : []);
  const LONG_CODE_LINES = 200;
  // 只有"原文比整理版更完整、且不算太长（≤200 行）"时才默认给原文；
  // 整理版更全（分析者把被调函数展开写过）就继续看整理版。
  const autoOriginal = originalLines.length > lines.length
    && originalLines.length <= LONG_CODE_LINES;
  // 有污点标注时，优先展示"能高亮得更多"的那一版：
  // taint 是照着整理版写的，切到原文后就会一条都高亮不出来。
  const taintHits = (candidate) => {
    if (!candidate || !candidate.length || !taintExprs.length) return 0;
    const text = candidate.join('\n');
    return taintExprs.filter((t) => taintMatch(text, t.expr)).length;
  };
  const beautifiedHits = taintHits(lines);
  const originalHits = taintHits(originalLines);
  let defaultOriginal = autoOriginal;
  if (taintExprs.length) {
    if (originalHits > beautifiedHits) defaultOriginal = true;
    else if (beautifiedHits > originalHits) defaultOriginal = false;
  }
  const useOriginal = state.showOriginal === undefined
    ? defaultOriginal
    : Boolean(state.showOriginal) && originalLines.length > 0;
  const shownLines = useOriginal ? originalLines : lines;
  if (originalLines.length && originalLines.length > lines.length) {
    const diff = originalLines.length - lines.length;
    const long = originalLines.length > LONG_CODE_LINES;
    const bar = div(`pseudo-elide${long ? '' : ' is-full'}`,
      span('', useOriginal
        ? (long
          ? `完整伪代码 ${fmtInt(originalLines.length)} 行（超过 ${LONG_CODE_LINES} 行，已全部展开）`
          : `完整伪代码 ${fmtInt(originalLines.length)} 行（不长，直接看全）`)
        : `原文 ${fmtInt(originalLines.length)} 行较长，这里先给摘要：省略 ${fmtInt(diff)} 行`),
      actionBtn('btn small ghost', 'code-original', null,
        span('', useOriginal ? '只看摘要' : `看完整 ${fmtInt(originalLines.length)} 行`)));
    box.append(bar);
  }
  const annotations = arr(data.annotations).filter((item) => numOrNull(item.line) !== null);
  // 有标注但当前版本一条都匹配不上：明确告诉用户，并提示可以切换版本
  if (taintExprs.length) {
    const shownText = shownLines.join('\n');
    const matched = taintExprs.filter((t) => taintMatch(shownText, t.expr)).length;
    if (!matched) {
      const other = useOriginal ? lines : originalLines;
      const otherHits = taintHits(other);
      box.append(div('taint-warn',
        span('', `污点表达式与当前代码对不上（0/${taintExprs.length} 命中）`),
        otherHits
          ? actionBtn('btn small ghost', 'code-original', null,
            useOriginal ? `切到摘要版（可高亮 ${otherHits} 条）` : `切到完整版（可高亮 ${otherHits} 条）`)
          : span('taint-warn-sub', '已排分析员补标，稍后再看')));
    }
  } else if (shownLines.length) {
    // 完全没有标注：界面必须说清楚，否则用户只会看到"这条链没有高亮"
    box.append(div('taint-warn',
      span('', '暂无污点标注'),
      span('taint-warn-sub', '已排分析员补标（taint 会逐字标在代码里），稍后刷新即可')));
  }
  shownLines.forEach((line, index) => {
    const text = str(line);
    // 条件直接标在代码里：汇点前插入红色注释行
    for (const ann of annotations) {
      if (numOrNull(ann.line) === index) {
        box.append(div('pseudo-cond-line', span('pseudo-no', '⤷'),
          span('pseudo-cond-text', `// ${str(ann.text)}`)));
      }
    }
    const isComment = /^\s*\/\//.test(text);
    const node = div(`pseudo-line${isComment ? ' note' : ''}${/^\s*(if|goto|return|for|while|switch)/.test(text) ? ' flow' : ''}${/\(.*\);?$/.test(text) ? ' call' : ''}`,
      span('pseudo-no', String(index + 1)), pseudoText(text, taintExprs));
    node.dataset.action = 'code-line'; node.dataset.addr = `L${index + 1}`;
    box.append(node); });
  return box; }
function normalizeForMatch(value) {
  // 去掉空白并记录每个有效字符在原文里的位置：伪代码里 `*(a1 + 64)` 和 `*(a1+64)`
  // 是同一个表达式，分析员写成哪种都得能高亮。
  const text = String(value || '');
  const chars = [];
  const offsets = [];
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (/\s/.test(ch)) continue;
    chars.push(ch);
    offsets.push(i);
  }
  return { text: chars.join(''), offsets };
}
function taintSpan(line, expr) {
  const needle = String(expr || '').replace(/\s+/g, '');
  if (!needle) return null;
  const hay = normalizeForMatch(line);
  const at = hay.text.indexOf(needle);
  if (at < 0) return null;
  return { start: hay.offsets[at], end: hay.offsets[at + needle.length - 1] + 1 };
}
function taintMatch(text, expr) {
  const needle = String(expr || '').replace(/\s+/g, '');
  if (!needle) return false;
  return normalizeForMatch(text).text.indexOf(needle) >= 0;
}
function pseudoText(text, taintExprs) {
  // 把污点表达式在原文里切出来包成 <mark>：黄底黑字，一眼能看到污点走到哪
  const host = span('pseudo-text');
  if (!taintExprs || !taintExprs.length) { host.textContent = text; return host; }
  const hits = [];
  for (const t of taintExprs) {
    const span = taintSpan(text, t.expr);
    if (span) hits.push({ start: span.start, end: span.end, why: t.why });
  }
  hits.sort((a, b) => a.start - b.start);
  if (!hits.length) { host.textContent = text; return host; }
  let pos = 0;
  for (const hit of hits) {
    if (hit.start < pos) continue;
    if (hit.start > pos) host.append(document.createTextNode(text.slice(pos, hit.start)));
    const mark = h('mark', { class: 'taint-mark', text: text.slice(hit.start, hit.end) });
    if (hit.why) mark.title = hit.why;
    host.append(mark);
    pos = hit.end; }
  if (pos < text.length) host.append(document.createTextNode(text.slice(pos)));
  return host; }
function codeCfg(state) {
  const data = state.data || {}; const blocks = arr(data.blocks);
  if (!blocks.length) return div('code-note', '控制图不可用：缺少基本块。');
  const grid = div('code-cfg'); grid.dataset.scrollKey = 'code-cfg';
  for (const block of blocks) {
    const card = div('cfg-block',
      div('cfg-head', span('cfg-addr', block.addr), span('cfg-lines', `${arr(block.lines).length} 行`),
        block.hasCall ? span('tag tone-info', 'call') : null),
      div('cfg-body', ...arr(block.lines).slice(0, 40).map((line) => div('cfg-line',
        span('cfg-line-addr', line.addr), span('cfg-line-text', line.text)))),
      div('cfg-tail', span('cfg-tail-text', str(block.tail))));
    card.dataset.action = 'code-block'; card.dataset.addr = block.addr;
    if (arr(block.successors).length) card.append(div('cfg-succ', ...arr(block.successors).map((succ) =>
      span('cfg-succ-chip', str(succ)))));
    grid.append(card); }
  return grid; }
function codeXrefPanel(state) {
  if (!state.xrefs) return null;
  const data = state.data || {}; const xrefs = data.xrefs || {};
  const panel = div('code-xrefs', div('xrefs-head', span('', '交叉引用'), actionBtn('btn small ghost', 'code-xrefs-close', null, '关闭')));
  for (const [label, key] of [['调用者', 'callers'], ['被调用', 'callees']]) {
    const rows = arr(xrefs[key]);
    panel.append(div('xrefs-title', `${label} · ${rows.length}`));
    if (!rows.length) panel.append(div('xrefs-empty', '无'));
    for (const row of rows.slice(0, 40)) {
      const name = key === 'callers' ? row.caller : row.callee;
      if (!name || name === '待定位') continue;
      panel.append(h('button', { class: 'xref-row', attrs: { type: 'button' },
        dataset: { action: 'code-open-name', name } },
        span('xref-name', str(name).slice(0, 50)),
        span('xref-addr', str(key === 'callers' ? row.caller_addr : row.callee_addr)))); } }
  return panel; }
function codeSideTabs(state) {
  const tabs = [['chain', '漏洞链'], ['fn', '文件内函数']];
  const bar = div('code-side-tabs');
  for (const [id, label] of tabs) {
    bar.append(h('button', {
      class: `code-side-tab${(state.sideTab || 'chain') === id ? ' active' : ''}`,
      attrs: { type: 'button' }, dataset: { action: 'code-side-tab', arg: id } },
      span('', label),
      id === 'fn' ? span('tab-count', fmtInt(state.fileFunctions.length || 0)) : null));
  }
  return bar;
}
function renderCodeView() {
  const state = codeState();
  if (!store.view) return div('view', emptyState({ iconName: 'code', title: '还没有任务', text: '先创建任务，再回来看代码视图。' }));
  // 没选函数就先自动挑一个：不能让人对着"从右侧点一条链"发呆。
  if (!state.name && !state.loading) {
    const picked = codeAutoPick();
    // 轮询用的是精简视图（不带 steps）：挑不出来就先拉一次完整视图
    if (!picked && !state._fullPending) {
      state._fullPending = true;
      refreshViewFull().finally(() => { state._fullPending = false; store.ui.forceRender = true; render(); });
    }
  }
  if (state.file && !state.fnLoading && state.fnFile !== state.file) loadFileFunctions();
  const wrap = div('view code-view');
  // 不再用大标题占一行：代码页要的是纵向空间，信息都并到"途经函数"那条里
  const layout = div('code-layout');
  const left = div('code-left');
  const brief = codeChainBrief(state);
  if (brief) left.append(brief);
  left.append(codeJumpBar(state));
  const body = div('code-body');
  const main = div('code-main');
  if (state.error) main.append(div('code-note tone-danger', state.error));
  else if (state.loading) main.append(div('code-note', '正在读取代码…'));
  else if (!state.name) main.append(div('code-note', '从右侧点一条链，或点上方途经函数，选择要看的函数。'));
  else main.append(codePseudo(state));
  if (state.xrefs) main.append(codeXrefPanel(state));
  body.append(main);
  left.append(body);
  const sideTab = str(state.sideTab, 'chain') || 'chain';
  const side = div('code-side-wrap', codeSideTabs(state),
    sideTab === 'fn' ? codeFunctionList(state) : codeChainList(state));
  layout.append(left, side);
  wrap.append(layout);
  return wrap; }
function codeOpenByName(name) {
  const eid = codeEid(); if (!eid || !name) return;
  api(`/api/engagements/${eid}/code/search?q=${encodeURIComponent(name)}`, { timeout: 15000 })
    .then((data) => {
      const hit = arr(data.results)[0];
      if (!hit) { showToast(`没找到函数：${name}`, 'warn'); return; }
      codeLoad(hit.file, hit.name);
    }).catch((error) => showError(error.message || '搜索失败')); }
function codeKeyHandler(event) {
  if (!store.view || store.ui.tab !== 'code') return;
  const tag = (event.target && event.target.tagName || '').toLowerCase();
  if (['input', 'textarea', 'select'].includes(tag) || event.metaKey || event.ctrlKey || event.altKey) return;
  const state = codeState();
  if (event.key === 'Tab') {
    event.preventDefault();
    const index = CODE_MODES.findIndex((mode) => mode.id === state.mode);
    state.mode = CODE_MODES[(index + 1) % CODE_MODES.length].id; render(); return; }
  if (event.key === 'x' || event.key === 'X') { event.preventDefault(); state.xrefs = !state.xrefs; render(); return; }
  if (event.key === 'n' || event.key === 'N') { event.preventDefault(); codeAnnotate('alias'); return; }
  if (event.key === '/') { event.preventDefault(); codeAnnotate('comment'); return; }
  if (event.key === 'Escape' && state.xrefs) { state.xrefs = false; render(); } }
function bindCodeActions() {
  document.addEventListener('click', (event) => {
    const node = event.target.closest('[data-action]'); if (!node) return;
    const action = node.dataset.action; const state = codeState();
    if (!action || !action.startsWith('code-')) return;
    if (action === 'code-chain') {
      // 记住用户点的是哪条链：之后触发的完整视图刷新 / autoPick 不能把选择抢走，
      // 否则就会出现"点了链没反应，得再点一次代码选项卡"。
      state.pendingChain = node.dataset.chain || null;
      state.chainId = state.pendingChain;
      store.ui.forceRender = true;  // 即使首个函数没变，也要重画链说明/途经函数
      const chain = arr(store.view.chains).find((item) => item.id === state.chainId);
      const first = arr(chain && chain.steps).find((step) => str(step.file) && str(step.fn))
        || (chain && chain.firstStep && str(chain.firstStep.fn) ? chain.firstStep : null);
      if (first) { state.pendingChain = null; codeLoad(first.file, first.fn); return; }
      if (chain && (numOrNull(chain.stepCount) || 0) > 0) {
        // 轻量视图里没有 steps：补一次完整视图再定位
        refreshViewFull().then(() => {
          if (state.pendingChain !== state.chainId) return;
          const full = arr(store.view && store.view.chains).find((item) => item.id === state.chainId);
          const hit = arr(full && full.steps).find((step) => str(step.file) && str(step.fn));
          state.pendingChain = null;
          if (hit) codeLoad(hit.file, hit.fn); else render();
        });
        return; }
      state.pendingChain = null;
      render();
      return; }
    if (action === 'code-brief-toggle') {
      store.ui.briefExpanded = !store.ui.briefExpanded;
      store.ui.forceRender = true; render(); return; }
    if (action === 'code-jump') { codeLoad(node.dataset.file, node.dataset.name); return; }
    if (action === 'code-side-tab') { state.sideTab = str(node.dataset.arg, 'chain'); store.ui.forceRender = true; render(); return; }
    if (action === 'code-fn-more') { state.fnLimit = (state.fnLimit || 1500) + 1500; loadFileFunctions(true); return; }
    if (action === 'code-mode') { state.mode = node.dataset.mode; render(); return; }
    if (action === 'code-original') { state.showOriginal = !state.showOriginal; store.ui.forceRender = true; render(); return; }
    if (action === 'code-line') { state.selected = node.dataset.addr || ''; render(); return; }
    if (action === 'code-block') { state.selected = node.dataset.addr || ''; return; }
    if (action === 'code-open-name') { codeOpenByName(node.dataset.name); return; }
    if (action === 'code-xrefs') { state.xrefs = true; render(); return; }
    if (action === 'code-xrefs-close') { state.xrefs = false; render(); return; }
    if (action === 'code-rename') { codeAnnotate('alias'); return; }
    if (action === 'code-comment') { codeAnnotate('comment'); return; }
    if (action === 'code-search') {
      const value = window.prompt('搜索函数名或文件路径');
      if (value) codeOpenByName(value); }
  });
  document.addEventListener('dblclick', (event) => {
    if (store.ui.tab !== 'code') return;
    const node = event.target.closest('[data-action="code-open-name"]');
    if (node) codeOpenByName(node.dataset.name); });
  document.addEventListener('keydown', codeKeyHandler); }
bindCodeActions();

/* ---------- 16. 调用树（剪枝 + 批量标记） ---------- */
function treeState() {
  if (!store.tree) store.tree = {
    rootId: null, rootFile: '', rootName: '', nodes: {}, expanded: new Set(),
    selected: new Set(), loading: false, error: null, depth: 3, markBusy: false };
  return store.tree; }
function treeAddNodes(node) {
  if (!node || !node.id) return;
  const state = treeState();
  state.nodes[node.id] = node;
  for (const child of arr(node.children)) treeAddNodes(child); }
function treeFirstStep() {
  const chain = arr(store.view && store.view.chains)[0];
  const step = arr(chain && chain.steps).find((item) => str(item.file) && str(item.fn));
  return step || null; }
async function treeLoadRoot(file, name) {
  const state = treeState(); const eid = codeEid();
  if (!eid || !name) return;
  state.loading = true; state.error = null; state.nodes = {}; state.expanded = new Set(); state.selected = new Set(); render();
  try {
    const q = new URLSearchParams({ file: str(file), name: str(name), depth: String(state.depth) });
    const data = await api(`/api/engagements/${eid}/tree?${q.toString()}`, { timeout: 40000 });
    if (!data.ok) throw new Error(data.error || '树构建失败');
    state.rootId = data.root.id; state.rootFile = data.root.file; state.rootName = data.root.name;
    treeAddNodes(data.root); state.expanded.add(data.root.id);
  } catch (error) { state.error = error.message || '加载失败'; }
  state.loading = false; render(); }
async function treeExpand(node) {
  const state = treeState(); const eid = codeEid();
  if (!eid || !node || !node.hasChildren) return;
  if (state.expanded.has(node.id)) { state.expanded.delete(node.id); render(); return; }
  if (!arr(node.children).length) {
    try {
      const q = new URLSearchParams({ file: node.file, name: node.name, depth: '2' });
      const data = await api(`/api/engagements/${eid}/tree?${q.toString()}`, { timeout: 40000 });
      if (data.ok && data.root) { treeAddNodes(data.root); state.nodes[node.id] = { ...data.root, id: node.id }; }
    } catch (error) { showToast(error.message || '展开失败', 'warn'); return; } }
  state.expanded.add(node.id); render(); }
function treeFlatten() {
  const state = treeState(); const out = [];
  const walk = (id, level) => {
    const node = state.nodes[id]; if (!node) return;
    out.push({ node, level });
    if (node.pruned || !state.expanded.has(id)) return;
    for (const child of arr(node.children)) walk(child.id, level + 1); };
  if (state.rootId) walk(state.rootId, 0);
  return out; }
function treeRow(item) {
  const state = treeState(); const node = item.node;
  const isSel = state.selected.has(node.id);
  const row = div(`tree-row${node.pruned ? ' pruned' : ''}${isSel ? ' selected' : ''}`,
    span('tree-indent', '　'.repeat(item.level)));
  const toggle = h('button', { class: 'tree-toggle', attrs: { type: 'button' },
    dataset: { action: 'tree-toggle', id: node.id } }, node.hasChildren ? (state.expanded.has(node.id) ? '▾' : '▸') : '·');
  row.append(toggle);
  const box = h('input', { class: 'tree-check', attrs: { type: 'checkbox' }, dataset: { action: 'tree-select', id: node.id } });
  if (isSel) box.checked = true;
  row.append(box);
  row.append(span(`tree-status ${node.status === 'analyzed' ? 'ok' : 'pending'}`, node.status === 'analyzed' ? '✓' : '○'));
  row.append(h('button', { class: 'tree-label', attrs: { type: 'button' },
    dataset: { action: 'tree-open', id: node.id } }, node.label || node.name));
  if (node.danger) row.append(span('tree-danger', str(node.danger).slice(0, 30)));
  if (node.pruned) row.append(span('tree-summary', node.summary || '已分析，枝叶已剪'));
  return row; }
function renderTreeView() {
  if (!store.view) return div('view', emptyState({ iconName: 'layers', title: '还没有任务', text: '先创建任务。' }));
  const state = treeState(); const eid = codeEid();
  const wrap = div('view tree-view');
  wrap.append(viewHead('调用树', '已分析完的子树会被剪掉，只在根节点留摘要；支持批量勾选与标记'));
  const step = treeFirstStep();
  const toolbar = div('tree-toolbar',
    actionBtn('btn small', 'tree-root-free', null, '从链首函数建树'),
    actionBtn('btn small ghost', 'tree-expand-all', null, '展开 2 层'),
    actionBtn('btn small ghost', 'tree-select-visible', null, '全选可见'),
    actionBtn('btn small ghost', 'tree-clear-select', null, '清空选择'),
    actionBtn('btn small', 'tree-mark', null, '标记所选已分析'),
    span('toolbar-spacer'),
    span('card-sub', state.rootName ? `根：${str(state.rootName).slice(0, 50)}` : '未选择根函数'));
  wrap.append(toolbar);
  if (state.error) wrap.append(div('code-note tone-danger', state.error));
  if (state.loading) wrap.append(div('code-note', '正在构建调用树…'));
  if (!state.rootId) {
    wrap.append(emptyState({ iconName: 'layers', title: step ? '从链首函数开始' : '还没有可用的根函数',
      text: step ? `点击「从链首函数建树」：${str(step.fn).slice(0, 60)}` : '等 marker 建链后再来。' }));
    return wrap; }
  const rows = treeFlatten();
  const list = div('tree-list');
  for (const item of rows) list.append(treeRow(item));
  wrap.append(list, div('tree-foot', span('card-sub', `${rows.length} 个可见节点 · 已选 ${state.selected.size}`)));
  return wrap; }
function bindTreeActions() {
  document.addEventListener('click', (event) => {
    const node = event.target.closest('[data-action]'); if (!node) return;
    const action = node.dataset.action; if (!action || !action.startsWith('tree-')) return;
    const state = treeState();
    if (action === 'tree-root-free') {
      const step = treeFirstStep();
      if (!step) { showToast('还没有链步骤', 'warn'); return; }
      treeLoadRoot(step.file, step.fn); return; }
    if (action === 'tree-toggle') { treeExpand(state.nodes[node.dataset.id]); return; }
    if (action === 'tree-open') {
      const item = state.nodes[node.dataset.id]; if (!item) return;
      store.ui.tab = 'code'; codeLoad(item.file, item.name); return; }
    if (action === 'tree-select-visible') {
      for (const item of treeFlatten()) state.selected.add(item.node.id);
      render(); return; }
    if (action === 'tree-clear-select') { state.selected.clear(); render(); return; }
    if (action === 'tree-expand-all') {
      for (const item of treeFlatten()) if (item.level < 2) state.expanded.add(item.node.id);
      render(); return; }
    if (action === 'tree-mark') {
      const items = [...state.selected].map((id) => state.nodes[id]).filter(Boolean)
        .map((item) => ({ file: item.file, name: item.name }));
      if (!items.length) { showToast('先勾选节点', 'warn'); return; }
      if (state.markBusy) return;
      state.markBusy = true;
      api(`/api/engagements/${codeEid()}/tree/mark`, { method: 'POST', body: { items } })
        .then((data) => { showToast(`已标记 ${data.marked || 0} 个函数为已分析`, 'ok'); state.markBusy = false; treeLoadRoot(state.rootFile, state.rootName); })
        .catch((error) => { showError(error.message || '标记失败'); state.markBusy = false; });
      return; }
  });
  document.addEventListener('change', (event) => {
    const node = event.target.closest('[data-action="tree-select"]'); if (!node) return;
    const state = treeState();
    if (node.checked) state.selected.add(node.dataset.id); else state.selected.delete(node.dataset.id);
    render(); }); }
bindTreeActions();

// 标签页重新可见时，把后台攒下的刷新一次性补上
if (typeof document !== 'undefined') {
  document.addEventListener('visibilitychange', () => {
    if (document.hidden || !store.ui.pendingRender) return;
    store.ui.pendingRender = false;
    store.ui.forceRender = true;
    render();
  });
}

if (typeof document !== 'undefined') boot();

/* 离线自检钩子：默认不暴露，仅在显式开启时提供只读引用。 */
if (typeof window !== 'undefined' && window.__NH_SELFTEST__) {
  window.NAS_HUNTER_TEST = { store, normalizeView, applyView, escapeHtml, viewKey, loadEngagement, render, stream }; }