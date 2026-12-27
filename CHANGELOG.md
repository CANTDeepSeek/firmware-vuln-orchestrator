# Changelog

## v2 — 2026-12-27

**G1/G3/G6 职责分层 · G3 成本优化 · G6 状态化上下文与三指标**

基线：`4f5b615`（Initial commit）。本版是仓库首个 GitHub Release；`v2` 标签指向的提交已包含下列全部改动。

### G1 — 候选发现补全

- 新增 `app/facts_graph.py`（纯函数，可单测）：
  - `suspicious_callers()`：对每个危险导入，扫描函数的伪代码/汇编，找真实调用者；
  - 排除 `sprintf`/`__imp_*`/`.plt` 这类 thunk；
  - 按 `(函数, 危险导入)` 去重，来源写入候选 `notes`（pseudo-scan / asm-scan）。
- 候选生成改为从 `suspicious_callers()` 出发，不再只信残缺的 `dangerous[].callers`。
- `reachable_eas()` 增加 `tableReaders` 作为间接调用边，并把 `_start/main` 加入可达性起点。
- `limits.maxSuspiciousChains`（默认 500）作为单二进制候选上限。
- 修复：`app/ida_graph.py` 与 IDA 自带模块撞名导致 IDA 导出全部 ImportError → 改名 `facts_graph.py` 并修 import；
- 修复：所有二进制 IDA 导出失败时 `recon.binary` 仍被标 done、G1 放行 → 现在抛错让 G1 停下来。

### G3 — 只做同一文件/同二进制的局部判定

- `40-analysis.md` 重写：只分析 current file / same binary，允许沿同文件 callers 追 `入口 → 调用者 → helper → sink`；跨文件/跨二进制/鉴权等边界交给 G6。
- G3 新增并持久化 `chain.localAnalysis`（DB 列 `chains.local_analysis`）：
  - `verdict`: `local_triggerable | needs_external_input | local_safe | unknown`
  - `summary / buffer / lengthCheck / pendingExternalInputs / evidence / localCallChain`
- `ida_slices._caller_pseudocode()` 现在先查 `dangerous[].callers`，再回退到 `functions[].pseudocode`
  - 修复 G1 扫出的新候选（`sub_4EC58` 等）G3 收到空伪代码的问题。
- G3 输出契约瘦身：
  - 文本 schema 与真正的结构化输出 `LocalAnalysisOut` 都只保留 `summary + chains[]`（dedupKey/status/localAnalysis/steps/evidence/notes）；
  - 删掉 codeReview / findings / tasks / functions / escalation 等无消费者字段；
  - 限制 steps ≤5、evidence ≤4、notes ≤120 字。
- **G3 规则预筛** `app/g3_prefilter.py`（保守）：
  - 常量长度 memcpy/memmove/strncpy（目标数组已声明且不超界）、
  - 短字面量 strcpy、无 `%` 的固定 sprintf、纯字面量 system/popen；
  - 该函数该危险函数的**全部**调用点都能证明才跳过 LLM；结果写 `local_safe` + `analysis_by=rule-prefilter`。
- **G3 批量**：
  - `_plan_g3_batches` 按 `(slug, funcEa)` 分桶；不足 4 条时用 callers/callees/tableReaders 邻接关系合并相邻函数；
  - 每批 ≤6；同函数 >6 自动拆批；
  - `_h_analysis_batch` 一次模型调用分析一批，输出按 dedupKey 一对一匹配；
  - 漏掉的条目只做单条规则兜底，不拖累同批。

### G6 — 只做跨文件/跨边界外部可控性

- `45-controllability.md` 聚焦跨边界：`pendingExternalInputs` → 外部可控性；不重做本地缓冲区/长度检查。
- 增加「边界侧的过滤和限制也必须查」：请求解析、请求行/header/Cookie/body 长度上限与截断、字符过滤、URL 解码、方法/后缀、鉴权、CGI 环境构造。
- G6 入选：除 G4 `impact ≥ g6.minScore` 外，G3 `localAnalysis.verdict` 为 `needs_external_input / local_triggerable` 的链也可进入 G6；`local_safe` 排除。
- 自主取证工具：
  - `list_funcs`（按名字子串查找，可 `binary:"*"` 跨所有 IDA facts）；
  - `ida_xrefs kind=all|callers|callees|table|data`，`table` 返回 `tableReaders`；
  - `ida_xrefs string` 跨二进制字符串引用搜索。
- 追加的 G6 状态化 loop：
  - 每轮固定输出 `metrics / callChain / openQuestions / roundGoal / probes / newLeads / done`；
  - 三指标：`externalReachable`、`controllable`（yes/no/unknown），`authStage`（pre-auth/post-auth/unknown）；
  - `verdict` 由 `_finalize` 从 metrics 推导（yes+yes+auth 已知 → triggerable；任一 no → not_triggerable；否则 unknown），仍需证据核对；
  - `callChain` 每跳有 id、kind、status(proven/open/broken)、evidence、why；有 open 边的 triggerable 会被降级；
  - `openQuestions` 带 id、status、links；解决的移出；
  - 每轮只重发 `probeResults` 上一轮；旧结果完整存服务端 `loop.results` 做证据核对；
  - `loop.evidenceIndex`：所有历史探针的 `probeId/op/args/status/chars/excerpt(≤400字)`，每轮都发；
  - 新探针 `read_evidence`：按 probeId 取回历史探针全文；
  - `loop.focus.mode=auth_only`：当 externalReachable=yes 且 controllable=yes、authStage=unknown 时，后续轮只查认证；
  - `loop.warnings`：上轮探针全已被 tried/无效时，不立刻死，明确警告并继续（最多 maxConsecutiveNoNew 次）。
- 默认 G6 loop 预算：`maxRounds 24`、`maxProbes 120`、`maxProbesPerRound 6`、`wallSec 1200`、`maxConsecutiveNoNew 3`、`maxIdaFunc 60`；loop 默认启用。

### 实测记录（AC15 单链）

只跑 `chn_726050ccefce6f72`（`sprintf() ← sub_4EC58 @ 0x4ec58`，源 `bin/httpd`）：

- G3 local：`needs_external_input`，并自己写出 `formSetCfm → sub_4EC58 → sprintf(s[64], "%s.list%d", a1, v11)`；
- G6 state-first loop（含 evidenceIndex、续跑、auth-only focus 后）最终：
  - `externalReachable=yes`
  - `controllable=yes`
  - `authStage=post-auth`
  - `callChain` H8「`R7WebsSecurityHandler` 拒绝分支的 `sub_2C954` 是否真正终止分发」仍为 `open`
  - `verdict=unknown`（由 `chainVerified=false` 降级），`confidence=medium`
- 因此：静态链条基本成型，剩余 H8 待动态/QEMU 或补读 `sub_2C954` 函数体证实；**本次 Release 不声称该漏洞已完成动态验证**。

### 测试

- 新增 `tests/test_g1_g3_scope.py`：G1 candidates、reachable tableReaders、G3 local contract、prefilter、batch plan。
- 扩展 `tests/test_g6_loop.py`：state metrics/callChain/openQuestions、verdict 推导、evidenceIndex、auth_only focus。
- `tests/run_all.py` 当前 8 个套件全部 PASS。
